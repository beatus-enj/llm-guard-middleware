"""
main.py v3 — LLM Guard Middleware（FastAPI 迁移版）

从 Flask v2 迁移记录：
  Step 1  改路由    @app.route → @app.post/@app.get, def → async def
  Step 2  改代理    requests.request → httpx.AsyncClient, iter_content → aiter_bytes
  Step 3  改生命周期 start_watcher()/daemon线程 → @asynccontextmanager lifespan
  Step 4  改告警    AlertManager(线程) → AsyncAlertManager(asyncio.Task)
"""

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager
from weakref import WeakKeyDictionary

import httpx
import uvicorn
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse

from app.config import Settings
from app.detector import ContentDetector
from app.metrics import get_metrics
from app.alerting import AsyncAlertManager
from app.hot_reload import try_watchdog_watcher

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("llm-guard")

# ── 全局单例 ──────────────────────────────────────────────────────────────────
settings    = Settings()
detector    = ContentDetector(settings)
metrics     = get_metrics()
alerter     = AsyncAlertManager(settings)   # Step 4: 原 AlertManager(settings)
_watcher    = None
_main_loop  = None  # 🟢 修复 Bug：用于暂存主事件循环的引用的全局变量
_start_time = time.time()
_infer_sems: "WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]" = WeakKeyDictionary()
_background_tasks: set[asyncio.Task] = set()
INFER_CONCURRENCY = int(
    getattr(settings, "INFER_CONCURRENCY", getattr(settings, "ML_MAX_CONCURRENCY", 16))
)
EXCLUDED_HOP_HEADERS = {"host", "transfer-encoding", "connection", "keep-alive", "content-length"}


def _track_task(coro) -> asyncio.Task:
    task = asyncio.create_task(coro)
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
    return task


# ── Step 3: 热更新回调（watchdog线程 → asyncio事件循环桥接）─────────────────

def _on_rule_reload():
    """
    watchdog 线程回调。
    通过全局缓存的 _main_loop 确保安全地将异步告警任务桥接到主主事件循环中。
    """
    success, count, err = detector.hot_reload()
    if success:
        metrics.record_rule_reload(count)
        metrics.set_gauge("rule_count", float(count))
    else:
        metrics.record_error()
        logger.error(f"❌ 规则热更新失败（已保留当前 {detector.rule_count} 条规则）: {err}")
    # 🟢 修复：不再依赖线程本地的 get_event_loop()，改用主线程留下的句柄
    if _main_loop and _main_loop.is_running():
        asyncio.run_coroutine_threadsafe(
            alerter.notify_rule_reload(success, count if success else 0, err), _main_loop
        )


# ── Step 3: lifespan（替代分散的 start_watcher() + daemon线程）──────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    v3 集中到 lifespan：
      - yield 前：启动告警 Task、文件监控
      - yield 后：cancel Task、stop watcher（资源确保释放）
    """
    global _watcher, _main_loop
    # 🟢 修复：在主线程的 lifespan 中捕获当前运行的 asyncio 事件循环
    _main_loop = asyncio.get_running_loop()

    # 1. 告警后台协程（替代 daemon 线程）
    alert_task = _track_task(alerter.worker_loop())
    alert_task.set_name("alert-worker")

    # 2. 热更新文件监控
    if settings.ENABLE_HOT_RELOAD:
        _watcher = try_watchdog_watcher(
            settings.RULES_CONFIG, _on_rule_reload, settings.HOT_RELOAD_POLL_SEC
        )
        _watcher.start()

    # 3. 初始化指标
    metrics.set_gauge("rule_count", float(detector.rule_count))
    metrics.set_gauge("ml_model_loaded", 1.0 if detector.model_loaded else 0.0)

    logger.info("🛡️  LLM Guard Middleware v3 (FastAPI) 启动成功并进入全时内联监视状态")
    logger.info(f"   上游:     {settings.UPSTREAM_URL}")
    logger.info(f"   规则数:   {detector.rule_count} 条")
    logger.info(f"   流式审核: {'✅' if settings.ENABLE_STREAM_GUARD else '❌'}")
    logger.info(f"   热更新:   {'✅' if settings.ENABLE_HOT_RELOAD else '❌'}")
    logger.info(f"   ML 模型:  {'✅' if detector.model_loaded else '❌'}")
    logger.info(f"   文档:     http://localhost:{settings.PORT}/docs")
    logger.info(f"   指标:     http://localhost:{settings.PORT}/metrics")

    yield  # ← 应用在此运行

    # 关闭清理
    alert_task.cancel()
    try:
        await alert_task
    except asyncio.CancelledError:
        pass
    for t in list(_background_tasks):
        t.cancel()
    if _background_tasks:
        await asyncio.gather(*_background_tasks, return_exceptions=True)
    if _watcher:
        _watcher.stop()
    logger.info("LLM Guard 已关闭")


app = FastAPI(
    title="LLM Guard Middleware",
    description="Prompt注入 & 有害内容安全代理 | 流式审核 | 规则热更新 | Prometheus指标",
    version="3.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    redirect_slashes=False, #只认白名单里的精确路径
)


# ════════════════════════════════════════════════════════════════════════════
#  辅助函数（逻辑与 v2 兼容并扩展出站/流式提取）
# ════════════════════════════════════════════════════════════════════════════

def extract_text(body: dict) -> str:
    texts = []
    for msg in body.get("messages", []):
        c = msg.get("content", "")
        if isinstance(c, str):
            texts.append(c)
        elif isinstance(c, list):
            texts.extend(p["text"] for p in c if isinstance(p, dict) and p.get("type") == "text")
    if "prompt" in body:
        p = body["prompt"]
        texts.extend([p] if isinstance(p, str) else [str(x) for x in p])
    return "\n".join(texts)


def extract_response_text(payload: dict) -> str:
    parts: list[str] = []
    for choice in payload.get("choices") or []:
        if not isinstance(choice, dict):
            continue
        msg = choice.get("message")
        if isinstance(msg, dict):
            if isinstance(msg.get("content"), str):
                parts.append(msg["content"])
            if isinstance(msg.get("reasoning_content"), str):
                parts.append(msg["reasoning_content"])
            for tc in msg.get("tool_calls") or []:
                if isinstance(tc, dict):
                    fn = tc.get("function")
                    if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                        parts.append(fn["arguments"])
        if isinstance(choice.get("text"), str):
            parts.append(choice["text"])
    return "\n".join(p for p in parts if p)


def build_safe_response(
    body: dict,
    result: dict,
    direction: str = "inbound",
    upstream_payload: dict | None = None,
) -> dict:
    guard = {
        "blocked": True,
        "direction": direction,
        "reason": result.get("reason", ""),
        "threat_type": result.get("threat_type", ""),
        "latency_ms": round(result.get("latency_ms", 0.0), 3),
    }
    model = (upstream_payload or {}).get("model") or body.get("model", "guarded")
    if "messages" in body or (upstream_payload or {}).get("object") == "chat.completion":
        return {
            "id": (upstream_payload or {}).get("id", "chatcmpl-guard-blocked"),
            "object": "chat.completion",
            "created": (upstream_payload or {}).get("created", 0),
            "model": model,
            "choices": [{"index": 0,
                         "message": {"role": "assistant", "content": settings.SAFE_REPLY_MESSAGE},
                         "finish_reason": "content_filter", "logprobs": None}],
            "usage": (upstream_payload or {}).get("usage") or {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            "_guard": guard,
        }
    return {
        "id": (upstream_payload or {}).get("id", "cmpl-guard-blocked"),
        "object": "text_completion",
        "created": (upstream_payload or {}).get("created", 0),
        "model": model,
        "choices": [{"index": 0, "text": settings.SAFE_REPLY_MESSAGE,
                     "finish_reason": "content_filter", "logprobs": None}],
        "usage": (upstream_payload or {}).get("usage") or {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        "_guard": guard,
    }


def build_sse_blocked_response(result: dict) -> StreamingResponse:
    payload = {
        "id": "chatcmpl-guard-blocked",
        "object": "chat.completion.chunk",
        "choices": [{
            "index": 0,
            "delta": {"role": "assistant", "content": settings.SAFE_REPLY_MESSAGE},
            "finish_reason": "content_filter",
        }],
        "_guard": {
            "blocked": True,
            "direction": "inbound",
            "reason": result.get("reason", ""),
            "threat_type": result.get("threat_type", ""),
            "latency_ms": round(result.get("latency_ms", 0.0), 3),
        },
    }

    async def _stream():
        yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")
        yield b"data: [DONE]\n\n"

    return StreamingResponse(
        _stream(),
        status_code=200,
        media_type="text/event-stream",
        headers={"X-Accel-Buffering": "no", "Cache-Control": "no-cache"},
    )


def _block_ratio() -> float:
    req = metrics.req_window.rate(60)
    blk = metrics.blocked_window.rate(60)
    return blk / req if req > 0 else 0.0


def _get_infer_sem() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _infer_sems.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(INFER_CONCURRENCY)
        _infer_sems[loop] = sem
    return sem


async def _run_blocking(fn, *args):
    async with _get_infer_sem():
        return await asyncio.to_thread(fn, *args)


# ════════════════════════════════════════════════════════════════════════════
#  代理核心与流式截断控制
# ════════════════════════════════════════════════════════════════════════════

async def proxy_non_stream(request: Request, path: str, body: dict, raw_body: bytes):
    """
    v3:  async def proxy_non_stream(request, path, body, raw_body):
             async with httpx.AsyncClient() as c:
                 resp = await c.request(...)
    """
    upstream_url = f"{settings.UPSTREAM_URL}/{path.lstrip('/')}"
    headers = {k: v for k, v in request.headers.items() if k.lower() not in EXCLUDED_HOP_HEADERS}

    try:
        async with httpx.AsyncClient(timeout=settings.UPSTREAM_TIMEOUT) as client:
            resp = await client.request(
                method=request.method,
                url=upstream_url,
                headers=headers,
                content=raw_body,
                params=dict(request.query_params),
            )
    except httpx.ConnectError:
        metrics.record_error()
        return JSONResponse({"error": f"无法连接上游: {settings.UPSTREAM_URL}"}, status_code=502)
    except httpx.TimeoutException:
        metrics.record_error()
        return JSONResponse({"error": "上游超时"}, status_code=504)

    try:
        payload = resp.json()
    except Exception:
        return JSONResponse({"error": "上游响应非 JSON"}, status_code=502)

    if isinstance(payload, dict):
        out_text = extract_response_text(payload)
        if out_text.strip():
            t_out = time.perf_counter()
            out_res = await _run_blocking(detector.detect, out_text)
            out_lat = (time.perf_counter() - t_out) * 1000
            metrics.record_detect_latency(out_lat)
            if out_res.get("blocked"):
                out_res["latency_ms"] = out_lat
                metrics.record_request(
                    blocked=True,
                    latency_ms=out_lat,
                    threat_type=out_res.get("threat_type"),
                    source=out_res.get("source"),
                )
                logger.warning(
                    f"🚫 出站拦截 | {out_res.get('threat_type')} | {str(out_res.get('reason', ''))[:80]}"
                )
                _track_task(alerter.check_and_alert(out_res, _block_ratio()))
                return JSONResponse(
                    build_safe_response(body, out_res, direction="outbound", upstream_payload=payload),
                    status_code=200,
                )

    return JSONResponse(payload, status_code=resp.status_code)


def _extract_sse_text(ev: bytes) -> str:
    """从单条 SSE 事件中提取待审核文本；仅当 data 载荷严格为 [DONE] 时返回空串。"""
    text = ev.decode("utf-8", errors="replace")
    data_lines: list[str] = []
    for line in text.splitlines():
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
    if not data_lines:
        return ""

    payload = "\n".join(data_lines).strip()
    if not payload or payload == "[DONE]":
        return ""

    try:
        obj = json.loads(payload)
    except Exception:
        # 非标准 JSON 片段直接走原文审核，避免文本含 [DONE] 或特殊标记时漏检
        return payload

    if not isinstance(obj, dict):
        return ""

    parts: list[str] = []
    for choice in obj.get("choices") or []:
        if not isinstance(choice, dict):
            continue
        delta = choice.get("delta")
        if isinstance(delta, dict):
            if isinstance(delta.get("content"), str):
                parts.append(delta["content"])
            if isinstance(delta.get("reasoning_content"), str):
                parts.append(delta["reasoning_content"])
            for tc in delta.get("tool_calls") or []:
                if isinstance(tc, dict):
                    fn = tc.get("function")
                    if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                        parts.append(fn["arguments"])
        if isinstance(choice.get("text"), str):
            parts.append(choice["text"])
    return "".join(parts)


MAX_EVENT_BYTES = 64 * 1024


def _split_events(buf: bytes):
    """切出已完整的 SSE 事件（以空行结尾），返回 (events, 剩余字节)。"""
    events = []
    while True:
        hits = [(buf.find(s), len(s)) for s in (b"\r\n\r\n", b"\n\n", b"\r\r")]
        hits = [(i, n) for i, n in hits if i != -1]
        if not hits:
            return events, buf
        i, n = min(hits)
        events.append(buf[: i + n])
        buf = buf[i + n:]


async def _guarded_events(chunks, check, flush_check=None):
    """按完整事件检测并转发；尾部先检测再进 flush_check，未命中才 yield；check 命中时抛 ConnectionResetError。"""
    buf = b""
    async for chunk in chunks:
        if not chunk:
            continue
        buf += chunk
        events, buf = _split_events(buf)
        if len(buf) > MAX_EVENT_BYTES:
            raise ConnectionResetError("Inline Threat Mitigation: oversized SSE event.")
        for ev in events:
            await check(ev)
            yield ev
    if buf:
        await check(buf)
    if flush_check is not None:
        await flush_check()
    if buf:
        yield buf


async def proxy_upstream_stream(request: Request, path: str, raw_body: bytes):
    """
    流式代理：对 SSE 逐 chunk 做内容审核
    内联威胁缓解：一旦违反安全规则，立刻发起物理级硬熔断，确保 0-Day 漏洞碎片被完全隔离
    """
    upstream_url = f"{settings.UPSTREAM_URL}/{path.lstrip('/')}"
    headers = {k: v for k, v in request.headers.items() if k.lower() not in EXCLUDED_HOP_HEADERS}
    stream_guard = detector.new_stream_guard() if settings.ENABLE_STREAM_GUARD else None

    async def check(ev: bytes) -> None:
        if not stream_guard:
            return
        text_piece = _extract_sse_text(ev)
        if not text_piece:
            metrics.record_stream_chunk(blocked=False)
            return
        blocked, result = await _run_blocking(stream_guard.feed, text_piece)
        if blocked and result:
            metrics.record_stream_chunk(blocked=True)
            logger.warning(
                f"🚨 [Inline Mitigation] 流式熔断! 类型: {result.get('threat_type')}, "
                f"原因: {result.get('reason','')[:60]}"
            )
            _track_task(alerter.check_and_alert(result, _block_ratio()))
            raise ConnectionResetError("Inline Threat Mitigation: hard termination.")

    async def check_flush() -> None:
        if not stream_guard:
            return
        blocked, result = await _run_blocking(stream_guard.flush)
        if blocked and result:
            metrics.record_stream_chunk(blocked=True)
            logger.warning(f"🚨 [Inline Mitigation] Flush 阶段触发拦截! 类型: {result.get('threat_type')}")
            _track_task(alerter.check_and_alert(result, _block_ratio()))
            raise ConnectionResetError(
                "Inline Threat Mitigation: Flush phase termination."
            )

    try:
        async with httpx.AsyncClient(timeout=settings.UPSTREAM_TIMEOUT) as client:
            async with client.stream(
                request.method,
                upstream_url,
                content=raw_body,
                headers=headers,
                params=dict(request.query_params),
            ) as resp:
                upstream_status = resp.status_code

                async def generate():
                    try:
                        async for ev in _guarded_events(resp.aiter_bytes(), check, check_flush):
                            yield ev
                    except ConnectionResetError as e:
                        # 必须单独捕获并向上层抛出，防止被下方的 Exception 拦截而下发格式化的错误 JSON
                        raise e
                    except Exception as e:
                        metrics.record_error()
                        logger.error(f"流式代理异常: {e}")
                        yield f"data: {json.dumps({'error': str(e)})}\n\n".encode()

                return StreamingResponse(
                    generate(),
                    status_code=upstream_status,
                    media_type="text/event-stream",
                    headers={"X-Accel-Buffering": "no", "Cache-Control": "no-cache"},
                )
    except httpx.ConnectError:
        metrics.record_error()
        return JSONResponse({"error": f"无法连接上游: {settings.UPSTREAM_URL}"}, status_code=502)
    except httpx.TimeoutException:
        metrics.record_error()
        return JSONResponse({"error": "上游超时"}, status_code=504)


# ════════════════════════════════════════════════════════════════════════════
#  核心请求处理
# ════════════════════════════════════════════════════════════════════════════

async def handle_llm_request(request: Request, path: str):
    t_start = time.perf_counter()
    raw_body = await request.body()

    try:
        body = json.loads(raw_body.decode("utf-8"))
        if not isinstance(body, dict):
            raise ValueError("JSON root must be an object")
    except Exception:
        raise HTTPException(status_code=400, detail="无效的 JSON 请求体")

    text = extract_text(body)
    is_stream = body.get("stream", False)

    if text.strip():
        t_detect = time.perf_counter()
        result = await _run_blocking(detector.detect, text)
        latency_ms = (time.perf_counter() - t_detect) * 1000
        result["latency_ms"] = latency_ms
        metrics.record_detect_latency(latency_ms)

        if result["blocked"]:
            total_ms = (time.perf_counter() - t_start) * 1000
            result["latency_ms"] = total_ms
            metrics.record_request(blocked=True, latency_ms=total_ms,
                                   threat_type=result.get("threat_type"),
                                   source=result.get("source"))
            logger.warning(
                f"🚫 拦截 | {result['threat_type']} | "
                f"{result['reason'][:80]} | {text[:60]!r}"
            )
            # Step 4: create_task fire-and-forget（持有引用防提前回收）
            _track_task(alerter.check_and_alert(result, _block_ratio()))
            if is_stream:
                return build_sse_blocked_response(result)
            return JSONResponse(build_safe_response(body, result, direction="inbound"))

    logger.info(f"✅ 通过检测 stream={is_stream}")

    if is_stream:
        total_ms = (time.perf_counter() - t_start) * 1000
        metrics.record_request(blocked=False, latency_ms=total_ms)
        return await proxy_upstream_stream(request, path, raw_body)

    resp = await proxy_non_stream(request, path, body, raw_body)   # Step 2: await
    total_ms = (time.perf_counter() - t_start) * 1000
    metrics.record_request(blocked=False, latency_ms=total_ms)
    return resp


# ════════════════════════════════════════════════════════════════════════════
#  Step 1: 改路由
#  v3: @app.post("/path") + async def handler(request: Request):
# ════════════════════════════════════════════════════════════════════════════

@app.post("/v1/chat/completions", tags=["LLM Proxy"])
@app.post("/chat/completions",    tags=["LLM Proxy"])
async def chat_completions(request: Request):
    return await handle_llm_request(request, "/v1/chat/completions")


@app.post("/v1/completions", tags=["LLM Proxy"])
@app.post("/completions",    tags=["LLM Proxy"])
async def completions(request: Request):
    return await handle_llm_request(request, "/v1/completions")


@app.get("/metrics", response_class=PlainTextResponse, tags=["Observability"])
async def prometheus_metrics():
    # Step 1: PlainTextResponse
    return PlainTextResponse(
        content=metrics.exposition(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@app.get("/guard/health", tags=["Guard"])
async def guard_health():
    # Step 1: return dict，FastAPI 自动序列化
    return {
        "status": "ok",
        "middleware": "llm-guard-fastapi",
        "version": "3.0.0",
        "upstream": settings.UPSTREAM_URL,
        "rule_engine": settings.ENABLE_RULE_ENGINE,
        "ml_model": settings.ENABLE_ML_MODEL,
        "stream_guard": settings.ENABLE_STREAM_GUARD,
        "hot_reload": settings.ENABLE_HOT_RELOAD,
        "model_loaded": detector.model_loaded,
        "rule_count": detector.rule_count,
        "uptime_sec": round(time.time() - _start_time, 1),
    }


@app.post("/guard/check", tags=["Guard"])
async def guard_check(request: Request):
    try:
        body = await request.json()   # Step 1: await
        text = body.get("text", "")
    except Exception:
        raise HTTPException(status_code=400, detail='需要 JSON: {"text": "..."}')
    t0 = time.perf_counter()
    result = await _run_blocking(detector.detect, text)
    result["latency_ms"] = round((time.perf_counter() - t0) * 1000, 3)
    return result                     # Step 1: 直接 return dict


@app.post("/guard/reload", tags=["Guard"])
async def guard_reload():
    success, count, err = detector.hot_reload()
    if success:
        metrics.record_rule_reload(count)
        metrics.set_gauge("rule_count", float(count))
        await alerter.notify_rule_reload(True, count)   # Step 4: await
        return {"success": True, "rule_count": count, "timestamp": int(time.time())}
    await alerter.notify_rule_reload(False, 0, err)     # Step 4: await
    raise HTTPException(status_code=500, detail=f"热更新失败: {err}")


@app.get("/guard/stats", tags=["Guard"])
async def guard_stats():
    req1m = metrics.req_window.rate(60)
    blk1m = metrics.blocked_window.rate(60)
    latency_win = getattr(metrics, "latency_window", None)
    detect_latency_avg_ms = (
        round(latency_win.rate(60) / req1m, 2)
        if (req1m > 0 and latency_win is not None and hasattr(latency_win, "rate"))
        else 0
    )
    return {
        "uptime_sec": round(time.time() - _start_time),
        "requests_1m": int(req1m),
        "blocked_1m": int(blk1m),
        "block_ratio_1m": round(blk1m / req1m, 4) if req1m > 0 else 0,
        "rule_count": detector.rule_count,
        "detect_latency_avg_ms": detect_latency_avg_ms,
        "model_loaded": detector.model_loaded,
    }


if __name__ == "__main__":
    logger.info("🛡️  LLM Guard Middleware v3 启动")
    logger.info(f"   上游: {settings.UPSTREAM_URL}  监听: :{settings.PORT}")
    logger.info(f"   流式审核: {'✅' if settings.ENABLE_STREAM_GUARD else '❌'}")
    logger.info(f"   热更新: {'✅' if settings.ENABLE_HOT_RELOAD else '❌'}")
    logger.info(f"   Prometheus: http://{settings.HOST}:{settings.PORT}/metrics")
    uvicorn.run(app, host=settings.HOST, port=settings.PORT, log_config=None)