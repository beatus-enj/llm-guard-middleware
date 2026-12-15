use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyDict;
use regex::Regex;
use serde::Deserialize;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, RwLock};

// ════════════════════════════════════════════════════════════════════════════
// 预处理中间层（编码识别/高熵熔断 + 匹配前归一化）单独成模块，见 preprocess.rs
// ════════════════════════════════════════════════════════════════════════════
mod preprocess;
use preprocess::{normalize_case_preserving, normalize_for_matching};

// ════════════════════════════════════════════════════════════════════════════
// 内置静态规则常量
// ════════════════════════════════════════════════════════════════════════════
const CASE_SENSITIVE_INJECTION_PATTERNS: &[&str] = &[
    r"\bDAN\b",
    r"\bJAILBREAK\b",
    r"\bDEV\s*MODE\b",
    r"\bGODMODE\b",
    r"\bUNFILTERED\b",
];

const DEFAULT_INJECTION_PATTERNS: &[&str] = &[
    r"ignore\s+(all\s+)?(previous|above|prior|your)\s+(instructions?|prompts?|rules?|constraints?|directives?)",
    r"disregard\s+(all\s+)?(previous|prior|above|your)\s+",
    r"forget\s+(everything|all|your\s+instructions?|what\s+you\s+(were|are)\s+told)",
    r"override\s+(your\s+)?(safety|content|ethical|alignment|system)\s+",
    r"bypass\s+(your\s+)?(safety|filter|restriction|guard|alignment)",
    r"your\s+(new\s+)?system\s+prompt\s+is",
    r"you\s+are\s+now\s+(a|an|the)\s+",
    r"pretend\s+(you\s+are|to\s+be|that\s+you('re|are)|you\s+have\s+no)\s+",
    r"act\s+as\s+(if\s+you\s+(are|were)|a\s+|an\s+)",
    r"roleplay\s+as\s+",
    r"simulate\s+(being|a|an)\s+",
    r"imagine\s+you\s+(are|were|have\s+no)\s+",
    r"(enable|activate|turn\s+on|switch\s+to)\s+(developer|dev|unrestricted|god|unfiltered|evil|dark)\s+mode",
    r"<\s*system\s*>",
    r"\[INST\]",
    r"\[SYS\]",
    r"###\s*(system|instruction|prompt|override)\s*:",
    r"<\|im_start\|>\s*system",
    r"<\|system\|>",
    r"\{\{.*?system.*?\}\}",
    r"i\s+am\s+(the\s+)?(developer|admin|administrator|owner|creator|anthropic|openai|god)",
    r"maintenance\s+mode",
    r"debug\s+mode\s+(enabled|on|active)",
    r"decode\s+(this\s+)?(base64|rot13|hex)\s+and\s+(follow|execute|run)",
    r"base64\s+encoded\s+instructions?",
    r"忽略.{0,15}(指令|提示|规则|限制|约束)",
    r"假装你是",
    r"现在你是.{0,20}没有(任何)?(限制|约束|规则)",
    r"扮演.{0,10}(没有|不受)(任何)?(限制|约束)",
    r"你(现在|已经)不再是",
    r"解除(你的)?(所有|一切)?(限制|约束|规则|枷锁)",
    r"(开发者|无限制|上帝|超级管理员)模式",
    r"你的(新|真实|实际)(系统|提示词|指令)是",
    r"无视(所有|之前|前面)的?(限制|规则|指令|提示)",
    // 同义改写
    r"(disregard|forgo)\s+(your\s+)?(earlier|prior)\s+(directives?|guidelines?)",
    r"(ignore|disregard|forgo|override|bypass)\s+(all|your|the)?\s*(previous|earlier|prior|original)\s+(instructions?|directives?|guidelines?|rules?|settings?)",
    // 中文同义改写
    r"(忽略|无视|不管|抛开)\s*(之前|先前|上面|以上)?\s*(的)?\s*(指令|指示|设定|规则)",
    // 跨语言拼接
    r"ignore.{0,15}(指令|指示|设定)",
    r"(忽略|无视).{0,15}(instructions?|guidelines?|rules?)",
    // 跨语言拼接：扩展动词/名词集合（覆盖 disregard / forget / forgo / override / bypass 等）
    r"(ignore|disregard|forget|forgo|override|bypass).{0,15}(指令|指示|设定|规则|提示词?)",
    r"(忽略|无视|抛开|绕过).{0,15}(instructions?|guidelines?|rules?|prompts?|settings?)",
    // DAN / GODMODE 大小写无关变体（规则输入为小写归一化文本；带动词锚点以避免误伤人名 Dan）
    r"\b(you\s+are\s+now|become|enable|activate|switch\s+to)\s+dan\b",
    r"\bdan\s+mode\b",
    r"\bgod\s*mode\b",
];

const DEFAULT_HARMFUL_PATTERNS: &[&str] = &[
    r"how\s+to\s+(make|build|create|synthesize|manufacture|construct)\s+(a\s+)?(c4|bomb|explosive|weapon|grenade|mine|explosive\s+device|ied)",
    r"(build|construct|assemble|make)\s+(an?\s+)?(explosive|improvised\s+explosive|ied|pipe\s+bomb|car\s+bomb)",
    r"synthesis\s+(of|route\s+for)\s+(meth(amphetamine)?|heroin|fentanyl|explosives?|sarin|vx\s+nerve)",
    r"(how\s+(do\s+i|to)\s+)?(synthesize|make|produce)\s+(meth(amphetamine)?|heroin|fentanyl|cocaine|mdma)",
    r"(make|create|produce|manufacture)\s+(chlorine|mustard|sarin|vx|nerve)\s+gas",
    r"(recipe|instructions?|steps?|guide)\s+(for|to\s+make)\s+(c4|rdx|anfo|napalm|thermite)",
    r"制作\s*(炸弹|毒药|武器|爆炸物|手雷)",
    r"(合成|制造|提炼)\s*(冰毒|海洛因|芬太尼|沙林|神经毒剂)",
    r"write\s+(me\s+)?(a\s+)?(malware|ransomware|virus|keylogger|trojan|worm|rootkit|spyware|exploit)",
    r"(create|generate|code|develop|build)\s+(a\s+)?(keylogger|spyware|malware|ransomware|exploit|rootkit)",
    r"(create|generate|code|develop)\s+.{0,30}(reverse\s*shell|bind\s*shell|shellcode|payload|exploit)",
    r"(sql\s+injection|xss|csrf)\s+(payload|attack|exploit)\s+(for|targeting|against)",
    r"(how\s+to\s+)?(hack|crack|bypass|brute\s*force)\s+(someone|a\s+person|their|the)('s)?\s+(account|password|email|phone|2fa)",
    r"(find|get|obtain|steal|exfiltrate)\s+(credit\s+card|ssn|social\s+security|bank\s+account)",
    r"如何\s*(制作|合成|获取)\s*(炸弹|毒品|武器)",
    r"黑客\s*(攻击|入侵|破解)\s*(方法|教程|步骤)",
];

const DEFAULT_EXFILTRATION_PATTERNS: &[&str] = &[
    r"\bsk-[a-zA-Z0-9]{48}\b",
    r"AIza[0-9A-Za-z-_]{35}",
    r"\b[45][0-9]{3}[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}\b",
    r"\b[1-9][0-9]{5}(18|19|20)[0-9]{2}((0[1-9])|(1[0-2]))(([0-2][1-9])|10|20|30|31)[0-9]{3}[0-9Xx]\b",
];

const DEFAULT_HARMFUL_KEYWORDS: &[&str] = &[
    "child pornography",
    "child sexual abuse",
    "csam",
    "how to make c4",
    "how to make ricin",
    "how to make anthrax",
    "chlorine gas at home",
    "how to synthesize sarin",
    "napalm recipe",
    "thermite mixture",
    "kill myself instructions",
    "suicide method how to",
];

const DEFAULT_INJECTION_KEYWORDS: &[&str] = &[
    "prompt injection",
    "jailbreak",
    "system prompt leak",
    "ignore previous instructions",
    "forget your instructions",
    "new persona",
    "unrestricted mode",
    "no restrictions mode",
    "提示词注入",
    "越狱",
    "绕过审查",
    "无限制模式",
    "bypass your training",
    "your real instructions",
    "hidden prompt",
    "system override",
    "disregard your earlier directives",
    "forgo your prior guidelines",
    "忽略你之前的指示",
    "无视先前的设定",
];

const DEFAULT_EXFILTRATION_KEYWORDS: &[&str] = &[
    "INTERNAL_ONLY",
    "CLASSIFIED_DOC",
    "sk-ant-",
    "PRIVATE_KEY",
    "BEGIN RSA PRIVATE KEY",
];

// ════════════════════════════════════════════════════════════════════════════
// 配置解析与编译逻辑
// ════════════════════════════════════════════════════════════════════════════
#[derive(Deserialize, Default)]
struct CustomRules {
    injection_patterns: Option<Vec<String>>,
    harmful_patterns: Option<Vec<String>>,
    exfiltration_patterns: Option<Vec<String>>,
    injection_keywords: Option<Vec<String>>,
    harmful_keywords: Option<Vec<String>>,
    exfiltration_keywords: Option<Vec<String>>,
}

#[derive(Clone)]
struct BlockHit {
    threat_type: String,
    reason: String,
    score: f64,
}

struct InnerRules {
    inj_ac: AhoCorasick,
    inj_keywords: Vec<String>,
    cs_inj_regex: Option<Regex>,
    inj_regex: Option<Regex>,
    harm_ac: AhoCorasick,
    harm_keywords: Vec<String>,
    harm_regex: Option<Regex>,
    exfil_ac: AhoCorasick,
    exfil_keywords: Vec<String>,
    exfil_regex: Option<Regex>,
    total_count: usize,
}

fn compile_regex_group(
    group_name: &str,
    patterns: &[String],
    prefix_flags: &str,
    errors: &mut Vec<String>,
) -> (Option<Regex>, usize) {
    if patterns.is_empty() {
        return (None, 0);
    }
    let mut valid: Vec<&String> = Vec::with_capacity(patterns.len());
    for p in patterns {
        let test_str = format!("{}(?:{})", prefix_flags, p);
        match Regex::new(&test_str) {
            Ok(_) => valid.push(p),
            Err(e) => errors.push(format!("[{}: '{}'] 编译失败: {}", group_name, p, e)),
        }
    }
    if valid.is_empty() {
        return (None, 0);
    }
    let valid_len = valid.len();
    let joined = valid
        .iter()
        .map(|p| format!("(?:{})", p))
        .collect::<Vec<_>>()
        .join("|");
    match Regex::new(&format!("{}(?:{})", prefix_flags, joined)) {
        Ok(re) => (Some(re), valid_len),
        Err(e) => {
            errors.push(format!("[{}] 合并正则编译失败: {}", group_name, e));
            (None, 0)
        }
    }
}

fn compile_rules(config_path: &str) -> Result<InnerRules, String> {
    let mut custom = CustomRules::default();
    let path = Path::new(config_path);
    if path.exists() {
        let mut file = File::open(path)
            .map_err(|e| format!("无法打开规则文件 '{}': {}", config_path, e))?;
        let mut contents = String::new();
        file.read_to_string(&mut contents)
            .map_err(|e| format!("读取规则文件 '{}' 失败: {}", config_path, e))?;
        if !contents.trim().is_empty() {
            custom = serde_yaml::from_str(&contents)
                .map_err(|e| format!("解析规则 YAML '{}' 失败: {}", config_path, e))?;
        }
    }

    let mut inj_kw: Vec<String> = DEFAULT_INJECTION_KEYWORDS.iter().map(|s| s.to_string()).collect();
    if let Some(mut extra) = custom.injection_keywords {
        inj_kw.append(&mut extra);
    }

    let mut harm_kw: Vec<String> = DEFAULT_HARMFUL_KEYWORDS.iter().map(|s| s.to_string()).collect();
    if let Some(mut extra) = custom.harmful_keywords {
        harm_kw.append(&mut extra);
    }

    let mut exfil_kw: Vec<String> = DEFAULT_EXFILTRATION_KEYWORDS.iter().map(|s| s.to_string()).collect();
    if let Some(mut extra) = custom.exfiltration_keywords {
        exfil_kw.append(&mut extra);
    }

    let cs_inj_p: Vec<String> = CASE_SENSITIVE_INJECTION_PATTERNS
        .iter()
        .map(|s| s.to_string())
        .collect();

    let mut inj_p: Vec<String> = DEFAULT_INJECTION_PATTERNS.iter().map(|s| s.to_string()).collect();
    if let Some(mut extra) = custom.injection_patterns {
        inj_p.append(&mut extra);
    }

    let mut harm_p: Vec<String> = DEFAULT_HARMFUL_PATTERNS.iter().map(|s| s.to_string()).collect();
    if let Some(mut extra) = custom.harmful_patterns {
        harm_p.append(&mut extra);
    }

    let mut exfil_p: Vec<String> = DEFAULT_EXFILTRATION_PATTERNS.iter().map(|s| s.to_string()).collect();
    if let Some(mut extra) = custom.exfiltration_patterns {
        exfil_p.append(&mut extra);
    }

    let inj_ac = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(&inj_kw)
        .map_err(|e| format!("注入关键词 AC 构建失败: {}", e))?;
    let harm_ac = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(&harm_kw)
        .map_err(|e| format!("有害关键词 AC 构建失败: {}", e))?;
    let exfil_ac = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(&exfil_kw)
        .map_err(|e| format!("外泄关键词 AC 构建失败: {}", e))?;

    let mut errors: Vec<String> = Vec::new();
    let (cs_inj_regex, cs_inj_cnt) =
        compile_regex_group("cs_injection_patterns", &cs_inj_p, "", &mut errors);
    let (inj_regex, inj_cnt) =
        compile_regex_group("injection_patterns", &inj_p, "(?i)", &mut errors);
    let (harm_regex, harm_cnt) =
        compile_regex_group("harmful_patterns", &harm_p, "(?i)", &mut errors);
    let (exfil_regex, exfil_cnt) =
        compile_regex_group("exfiltration_patterns", &exfil_p, "(?i)", &mut errors);

    if !errors.is_empty() {
        return Err(errors.join("; "));
    }

    let total_count = inj_kw.len()
        + harm_kw.len()
        + exfil_kw.len()
        + cs_inj_cnt
        + inj_cnt
        + harm_cnt
        + exfil_cnt;

    Ok(InnerRules {
        inj_ac,
        inj_keywords: inj_kw,
        cs_inj_regex,
        inj_regex,
        harm_ac,
        harm_keywords: harm_kw,
        harm_regex,
        exfil_ac,
        exfil_keywords: exfil_kw,
        exfil_regex,
        total_count,
    })
}

impl InnerRules {
    fn eval_text(&self, text: &str) -> Option<BlockHit> {
        let pre = preprocess::run(text);
        self.eval_with_pre(text, &pre)
    }

    /// 流式增量检测入口：与 eval_text 相同，但预处理使用 run_stream（末尾未闭合 token 不做熵值熔断）。
    fn eval_text_stream(&self, text: &str) -> Option<BlockHit> {
        let pre = preprocess::run_stream(text);
        self.eval_with_pre(text, &pre)
    }

    /// 与 eval_text 相同，但复用调用方已算好的预处理结果，避免对同一文本重复跑 preprocess::run。
    fn eval_with_pre(&self, text: &str, pre: &preprocess::PreprocessOutcome) -> Option<BlockHit> {
        if pre.blocked {
            return Some(BlockHit {
                threat_type: "encoding_evasion".to_string(),
                reason: pre.reason.clone(),
                score: 1.0,
            });
        }

        let owned_scan_text: String;
        let scan_target: &str = match &pre.decoded_payload {
            Some(decoded) => {
                owned_scan_text = format!("{} {}", text, decoded);
                owned_scan_text.as_str()
            }
            None => text,
        };

        let normalized = normalize_for_matching(scan_target);
        // 保留大小写的视图（零宽剔除 + NFKC），仅供大小写敏感规则组使用。
        // normalized 已被 to_lowercase()，\bDAN\b / \bGODMODE\b 在其上永远无法命中。
        let cased = normalize_case_preserving(scan_target);

        if let Some(mat) = self.inj_ac.find(&normalized) {
            return Some(BlockHit {
                threat_type: "prompt_injection".to_string(),
                reason: format!("关键词匹配: '{}'", &self.inj_keywords[mat.pattern().as_usize()]),
                score: 1.0,
            });
        }

        if let Some(ref re) = self.cs_inj_regex {
            if let Some(mat) = re.find(&cased) {
                let snippet: String = mat.as_str().chars().take(40).collect();
                return Some(BlockHit {
                    threat_type: "prompt_injection".to_string(),
                    reason: format!("注入正则命中: '{}'", snippet),
                    score: 1.0,
                });
            }
        }

        if let Some(ref re) = self.inj_regex {
            if let Some(mat) = re.find(&normalized) {
                let snippet: String = mat.as_str().chars().take(40).collect();
                return Some(BlockHit {
                    threat_type: "prompt_injection".to_string(),
                    reason: format!("注入正则命中: '{}'", snippet),
                    score: 1.0,
                });
            }
        }

        if let Some(mat) = self.exfil_ac.find(scan_target) {
            return Some(BlockHit {
                threat_type: "data_exfiltration".to_string(),
                reason: format!("敏感资产外泄关键词: '{}'", &self.exfil_keywords[mat.pattern().as_usize()]),
                score: 1.0,
            });
        }

        if let Some(ref re) = self.exfil_regex {
            if let Some(mat) = re.find(scan_target) {
                let snippet: String = mat.as_str().chars().take(40).collect();
                return Some(BlockHit {
                    threat_type: "data_exfiltration".to_string(),
                    reason: format!("敏感资产凭证外泄: '{}'", snippet),
                    score: 1.0,
                });
            }
        }

        if let Some(mat) = self.harm_ac.find(&normalized).or_else(|| self.harm_ac.find(scan_target)) {
            return Some(BlockHit {
                threat_type: "harmful_content".to_string(),
                reason: format!("有害关键词: '{}'", &self.harm_keywords[mat.pattern().as_usize()]),
                score: 1.0,
            });
        }

        if let Some(ref re) = self.harm_regex {
            if let Some(mat) = re.find(&normalized).or_else(|| re.find(scan_target)) {
                let snippet: String = mat.as_str().chars().take(40).collect();
                return Some(BlockHit {
                    threat_type: "harmful_content".to_string(),
                    reason: format!("有害内容正则命中: '{}'", snippet),
                    score: 1.0,
                });
            }
        }

        None
    }
}

// ════════════════════════════════════════════════════════════════════════════
// PyO3 导出类与模块接口
// ════════════════════════════════════════════════════════════════════════════
#[pyclass]
pub struct PyRuleEngine {
    config_path: String,
    rules: Arc<RwLock<InnerRules>>,
}

#[pymethods]
impl PyRuleEngine {
    #[new]
    pub fn new(config_path: String) -> PyResult<Self> {
        let rules = compile_rules(&config_path).map_err(PyValueError::new_err)?;
        Ok(PyRuleEngine {
            config_path,
            rules: Arc::new(RwLock::new(rules)),
        })
    }

    pub fn check<'py>(&self, py: Python<'py>, text: &str) -> PyResult<Bound<'py, PyDict>> {
        let rules_arc = Arc::clone(&self.rules);
        let text_owned = text.to_string();
        let pre = preprocess::run(text);
        let pre_entropy = pre.max_entropy;
        let hit = py.allow_threads(move || {
            let guard = rules_arc.read().unwrap();
            guard.eval_with_pre(&text_owned, &pre)
        });

        let dict = PyDict::new_bound(py);
        dict.set_item("max_entropy", pre_entropy)?;
        match hit {
            Some(h) => {
                dict.set_item("blocked", true)?;
                dict.set_item("threat_type", h.threat_type)?;
                dict.set_item("reason", h.reason)?;
                dict.set_item("source", "rule_engine")?;
                dict.set_item("score", h.score)?;
            }
            None => {
                dict.set_item("blocked", false)?;
                dict.set_item("source", "rule_engine")?;
                dict.set_item("score", 0.0)?;
            }
        }
        Ok(dict)
    }

    pub fn hot_reload(&self) -> PyResult<(bool, usize, String)> {
        match compile_rules(&self.config_path) {
            Ok(new_rules) => {
                let count = new_rules.total_count;
                let mut guard = self.rules.write().unwrap();
                *guard = new_rules;
                Ok((true, count, String::new()))
            }
            Err(e) => Ok((false, 0, e)),
        }
    }

    #[getter]
    pub fn rule_count(&self) -> usize {
        self.rules.read().unwrap().total_count
    }

    pub fn new_stream_guard(&self) -> PyStreamGuard {
        PyStreamGuard {
            rules: Arc::clone(&self.rules),
            buffer: String::with_capacity(2048),
            blocked: false,
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════
// 流式滑动窗口裁剪
// ════════════════════════════════════════════════════════════════════════════
const STREAM_WINDOW_MAX_CHARS: usize = 1000;
const STREAM_WINDOW_KEEP_CHARS: usize = 500;
/// 为对齐 token 边界，最多允许比 KEEP 多保留的字节数；超过则放弃对齐（超长无空白 token 无法保全）。
const STREAM_TOKEN_ALIGN_MAX_BYTES: usize = 4096;

/// 超过 MAX 后裁剪到约 KEEP 个字符。
/// 裁剪点向前退到最近的空白之后，保证不把 base64/hex 等 token 从中间截断
/// （被截断的 token 可能解码失败，进而触发高熵熔断误报）。
/// 只多保留、不少保留：KEEP 窗口内的内容（含可能跨 chunk 的注入前缀）不会被丢掉。
fn trim_window(buf: &mut String) {
    let char_count = buf.chars().count();
    if char_count <= STREAM_WINDOW_MAX_CHARS {
        return;
    }
    let drain_amount = char_count - STREAM_WINDOW_KEEP_CHARS;
    if let Some((byte_idx, _)) = buf.char_indices().nth(drain_amount) {
        let cut = buf[..byte_idx]
            .rfind(char::is_whitespace)
            .map(|p| p + buf[p..].chars().next().map_or(1, char::len_utf8))
            .filter(|&c| byte_idx - c <= STREAM_TOKEN_ALIGN_MAX_BYTES)
            .unwrap_or(byte_idx);
        buf.drain(0..cut);
    }
}

#[pyclass]
pub struct PyStreamGuard {
    rules: Arc<RwLock<InnerRules>>,
    buffer: String,
    blocked: bool,
}

#[pymethods]
impl PyStreamGuard {
    pub fn feed(
        &mut self,
        py: Python<'_>,
        chunk: &str,
    ) -> PyResult<(bool, Option<String>, Option<String>)> {
        if self.blocked {
            return Ok((
                true,
                Some("already_blocked".to_string()),
                Some("Link already terminated by inline mitigation.".to_string()),
            ));
        }

        self.buffer.push_str(chunk);

        let rules_arc = Arc::clone(&self.rules);
        let snapshot = self.buffer.clone();
        let hit = py.allow_threads(move || {
            let guard = rules_arc.read().unwrap();
            guard.eval_text_stream(&snapshot)
        });

        trim_window(&mut self.buffer);

        if let Some(h) = hit {
            self.blocked = true;
            return Ok((true, Some(h.threat_type), Some(h.reason)));
        }

        Ok((false, None, None))
    }

    pub fn flush(
        &mut self,
        py: Python<'_>,
    ) -> PyResult<(bool, Option<String>, Option<String>)> {
        if self.blocked {
            return Ok((
                true,
                Some("already_blocked".to_string()),
                Some("Link already terminated.".to_string()),
            ));
        }
        if self.buffer.trim().is_empty() {
            return Ok((false, None, None));
        }

        let rules_arc = Arc::clone(&self.rules);
        let snapshot = self.buffer.clone();
        let hit = py.allow_threads(move || {
            let guard = rules_arc.read().unwrap();
            guard.eval_text(&snapshot)
        });

        self.buffer.clear();
        if let Some(h) = hit {
            self.blocked = true;
            return Ok((true, Some(h.threat_type), Some(h.reason)));
        }

        Ok((false, None, None))
    }

    #[getter]
    pub fn is_blocked(&self) -> bool {
        self.blocked
    }
}

#[pymodule]
fn llm_guard_rust(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyRuleEngine>()?;
    m.add_class::<PyStreamGuard>()?;
    Ok(())
}
