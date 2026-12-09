//! Built-in redaction rules translated from `internal/redact/redact.go`,
//! `internal/redact/more.go`, and `internal/redact/crypto.go`.
//!
//! UNCERTAIN: Go RE2's `\d`, `\s`, and `\b` use ASCII-oriented semantics,
//! while Rust `regex` gives them Unicode semantics by default. The patterns
//! below intentionally preserve the expanded Go source text exactly rather
//! than rewriting those escapes or adding Unicode-disabling flags.

use crate::re_utils::go_regex;
use std::sync::LazyLock;

use regex::Regex;

use crate::predicates::{
    b58_run_51, b58_run_85, base32_run_56, bip32_key, bucket_ok, chinese_id, date_ok, email_at,
    field_at, header_value, hidden_in_url, home_at, host_ok, iban_at, ipv4_at, ipv6_ok, key_at,
    line_host_ok, line_user_ok, luhn, mac_ok, named_secret_at, not_a_slug, not_a_variable,
    not_line_ident, not_package_pin, passport_ok, phone_at, real_email, secret_value,
    seed_phrase_at, serial_ok, solana_key, solana_keypair, ssn_ok, stellar_seed, user_ok,
    wallet_key_at, wif_key,
};

pub type OkFn = fn(&str) -> bool;
pub type AtFn = fn(&str, usize, usize) -> bool;
pub type FixFn = fn(&str, usize, usize) -> (usize, usize, bool);
pub type MayFn = fn(&str) -> bool;

pub struct Rule {
    pub kind: &'static str,
    pub re: LazyLock<Regex>,
    pub markers: &'static [&'static str],
    pub fold: &'static [&'static str],
    pub bound: &'static str,
    pub ok: Option<OkFn>,
    pub at: Option<AtFn>,
    pub fix: Option<FixFn>,
    pub back: usize,
    pub ahead: usize,
    pub cat: &'static str,
    pub field: bool,
    pub any_group: bool,
    pub groups: &'static [&'static str],
    pub group_ok: &'static [OkFn],
    pub may: Option<MayFn>,
}

pub const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
pub const TOKEN_CH: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
pub const DIGITS: &str = "0123456789";
pub const MIN_CUSTOM_LEN: usize = 4;
pub const QUOTE: &str = r##"(?:\\?["'])?"##;
pub const SECRET_CH: &str = r##"[A-Za-z0-9_\-./+=~!@#%^&*]"##;

pub const CAT_PERSONAL: &str = "personal";
pub const SEP: &str = r##"["']?[ \t]*(?:[:#=：][ \t]*)?"##;
pub const MONTHS: &str = r##"(?i:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?"##;
pub const PATH_NAME: &str = r##"[^\s/\\:*?"'<>|,;()\[\]{}`$%]{1,64}"##;
pub const HOST_RE: &str = r##"[A-Za-z0-9][A-Za-z0-9-]{0,62}(?:\.[A-Za-z0-9-]{1,63})*"##;
pub const UNIX_USER: &str = r##"[a-z_][a-z0-9_.-]{0,31}"##;
pub const LINE_USER: &str = r##"[A-Za-z0-9_][A-Za-z0-9._-]{0,31}"##;
pub const BUCKET_RE: &str = r##"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?"##;

pub const SECRET_NAMES_PATTERN: &str = r##"password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|priv[_-]?key|credential"##;
pub const SECRET_MARKERS: &[&str] = &[
    "pass",
    "PASS",
    "Pass",
    "secret",
    "SECRET",
    "Secret",
    "token",
    "TOKEN",
    "Token",
    "key",
    "KEY",
    "Key",
    "credential",
    "CREDENTIAL",
    "Credential",
];

pub const CJK_PASSWORD_NAMES: &[&str] = &[
    "密码",
    "密碼",
    "口令",
    "PIN码",
    "PIN碼",
    "PIN 码",
    "安全码",
    "安全碼",
    "パスワード",
    "暗証番号",
    "비밀번호",
    "암호",
    "비번",
];
pub const CJK_PASSWORD_FOLD: &[&str] = &[
    "密码",
    "密碼",
    "口令",
    "pin码",
    "pin碼",
    "pin 码",
    "安全码",
    "安全碼",
    "パスワード",
    "暗証番号",
    "비밀번호",
    "암호",
    "비번",
];
pub const CJK_KEY_NAMES: &[&str] = &[
    "密钥",
    "密鑰",
    "秘钥",
    "秘鑰",
    "私钥",
    "私鑰",
    "金钥",
    "金鑰",
    "令牌",
    "权杖",
    "權杖",
    "授权码",
    "授權碼",
    "秘密鍵",
    "トークン",
    "シークレット",
    "APIキー",
    "アクセスキー",
    "토큰",
    "비밀키",
    "API 키",
    "API키",
];
pub const CJK_KEY_FOLD: &[&str] = &[
    "密钥",
    "密鑰",
    "秘钥",
    "秘鑰",
    "私钥",
    "私鑰",
    "金钥",
    "金鑰",
    "令牌",
    "权杖",
    "權杖",
    "授权码",
    "授權碼",
    "秘密鍵",
    "トークン",
    "シークレット",
    "apiキー",
    "アクセスキー",
    "토큰",
    "비밀키",
    "api 키",
    "api키",
];
pub const CJK_COPULAS: &[&str] = &["为", "為", "是", "："];

pub const WALLET_KEY_CUES: &[&str] = &[
    "priv",
    "secret",
    "signer",
    "signing",
    "deployer",
    "wallet",
    "pk",
    "私钥",
    "私鑰",
    "秘密鍵",
    "개인키",
    "비밀키",
];
pub const SEED_CUES: &[&str] = &[
    "seed",
    "mnemonic",
    "phrase",
    "recovery",
    "助记词",
    "助記詞",
    "シード",
    "ニーモニック",
    "시드",
    "니모닉",
];
pub const BUCKET_HOSTS: &[&str] = &[
    "amazonaws.com",
    "googleapis.com",
    "cloud.google.com",
    "aliyuncs.com",
    "myqcloud.com",
    "windows.net",
    "cloudflarestorage.com",
    "digitaloceanspaces.com",
    "myhuaweicloud.com",
    "volces.com",
];

macro_rules! rule {
    ($kind:expr, $pattern:expr $(,)?) => {
        Rule {
            kind: $kind,
            re: LazyLock::new(|| go_regex($pattern).expect("invalid built-in redaction rule")),
            markers: &[],
            fold: &[],
            bound: "",
            ok: None,
            at: None,
            fix: None,
            back: 0,
            ahead: 0,
            cat: "",
            field: false,
            any_group: false,
            groups: &[],
            group_ok: &[],
            may: None,
        }
    };
}

static ALL_RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        // redact.go: rules.
        Rule {
            markers: &["PRIVATE KEY"],
            ..rule!(
                "PRIVATE_KEY",
                r##"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]+?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"##,
            )
        },
        Rule {
            markers: &["sk-"],
            bound: TOKEN_CH,
            ok: Some(not_a_slug),
            ..rule!(
                "API_KEY",
                r##"sk-(?:ant-|proj-|or-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"##,
            )
        },
        Rule {
            markers: &["_sk_"],
            bound: TOKEN_CH,
            ok: Some(secret_value),
            ..rule!("API_KEY", r##"[a-z]{2,4}_sk_[A-Za-z0-9_-]{20,}"##)
        },
        Rule {
            markers: &["ark-"],
            bound: TOKEN_CH,
            ok: Some(secret_value),
            ..rule!("API_KEY", r##"ark-[A-Za-z0-9][A-Za-z0-9_-]{15,}"##)
        },
        Rule {
            markers: &["gh", "github_pat_", "glpat-"],
            bound: TOKEN_CH,
            ..rule!(
                "API_KEY",
                r##"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,})"##,
            )
        },
        Rule {
            markers: &["AIza"],
            bound: TOKEN_CH,
            ..rule!("API_KEY", r##"AIza[0-9A-Za-z_-]{35}"##)
        },
        Rule {
            markers: &["xox"],
            bound: TOKEN_CH,
            ..rule!("API_KEY", r##"xox[abposr]-[0-9A-Za-z-]{10,}"##)
        },
        Rule {
            markers: &["_live_"],
            bound: TOKEN_CH,
            ..rule!("API_KEY", r##"(?:sk|rk)_live_[0-9A-Za-z]{20,}"##)
        },
        Rule {
            markers: &["AKIA", "ASIA"],
            bound: ALNUM,
            ..rule!("API_KEY", r##"(?:AKIA|ASIA)[0-9A-Z]{16}"##)
        },
        Rule {
            markers: &["hf_", "gsk_", "xai-", "npm_", "pypi-", "dop_v1_", "SG."],
            bound: TOKEN_CH,
            ..rule!(
                "API_KEY",
                r##"(?:hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,}|dop_v1_[a-f0-9]{64}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})"##,
            )
        },
        Rule {
            markers: &["cfut_", "cfat_", "cfk_", "cfoat_"],
            bound: TOKEN_CH,
            ..rule!("API_KEY", r##"cf(?:ut|at|k|oat)_[A-Za-z0-9_-]{40,}"##)
        },
        Rule {
            markers: &["v1.0-"],
            bound: TOKEN_CH,
            ..rule!("API_KEY", r##"v1\.0-[A-Za-z0-9]{16,}-[A-Za-z0-9]{40,}"##,)
        },
        Rule {
            markers: &["eyJhIjoi"],
            bound: TOKEN_CH,
            ..rule!("TOKEN", r##"eyJhIjoi[A-Za-z0-9+/_-]{40,}={0,2}"##,)
        },
        Rule {
            fold: &["x-auth-"],
            ahead: 120,
            ok: Some(not_a_variable),
            ..rule!(
                "SECRET",
                r##"(?i)x-auth-(?:user-service-)?key["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9._-]{16,})"##,
            )
        },
        Rule {
            markers: &["eyJ"],
            bound: TOKEN_CH,
            ..rule!(
                "TOKEN",
                r##"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"##,
            )
        },
        Rule {
            markers: &["://"],
            ok: Some(not_a_variable),
            at: Some(hidden_in_url),
            ..rule!(
                "PASSWORD",
                r##"[A-Za-z][A-Za-z0-9+.-]*://[^\s:@/?#"'<>]*:([^\s@/?#"'<>]{3,})@"##,
            )
        },
        Rule {
            markers: SECRET_MARKERS,
            ok: Some(secret_value),
            at: Some(field_at),
            field: true,
            ..rule!(
                "SECRET",
                r##"(?i)[A-Za-z0-9_.-]*(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|priv[_-]?key|credential)[A-Za-z0-9_.-]*(?:\\?["'])?[ \t]*[:=][ \t]*(?:\\?["'])?([A-Za-z0-9_\-./+=~!@#%^&*]{8,})"##,
            )
        },
        Rule {
            markers: &["key", "KEY", "Key", "pass", "PASS", "Pass"],
            ok: Some(secret_value),
            at: Some(named_secret_at),
            field: true,
            ..rule!(
                "SECRET",
                r##"(?:^|[^A-Za-z0-9_.-])[A-Za-z0-9_.-]*_(?:KEY|PASS)(?:\\?["'])?[ \t]*[:=][ \t]*(?:\\?["'])?([A-Za-z0-9_\-./+=~!@#%^&*]{8,})"##,
            )
        },
        Rule {
            markers: &[
                "authorization",
                "AUTHORIZATION",
                "Authorization",
                "cookie",
                "COOKIE",
                "Cookie",
            ],
            ok: Some(header_value),
            ..rule!(
                "SECRET",
                r##"(?im)^[ \t]*(?:authorization|cookie)[ \t]*:[ \t]*(\S[^\r\n]{7,})"##,
            )
        },
        Rule {
            markers: &["key", "KEY", "Key"],
            ok: Some(secret_value),
            at: Some(field_at),
            field: true,
            ..rule!(
                "SECRET",
                r##"(?i)(?:^|[^A-Za-z0-9_.-])(?:\\?["'])?key(?:\\?["'])?[ \t]*[:=][ \t]*(?:\\?["'])?([A-Za-z0-9_\-./+=~!@#%^&*]{16,})"##,
            )
        },
        Rule {
            fold: CJK_PASSWORD_FOLD,
            back: 64,
            ahead: 100,
            ok: Some(not_a_variable),
            field: true,
            ..rule!(
                "PASSWORD",
                r##"(?i)(?:密码|密碼|口令|PIN码|PIN碼|PIN 码|安全码|安全碼|パスワード|暗証番号|비밀번호|암호|비번)[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*|は[ \t]*|는[ \t]*)?(?:\\?["'“「])?([A-Za-z0-9_\-./+=~!@#%^&*]{3,63}[A-Za-z0-9_\-/+=~!@#%^&*])"##,
            )
        },
        Rule {
            fold: CJK_KEY_FOLD,
            back: 64,
            ahead: 100,
            at: Some(key_at),
            field: true,
            ..rule!(
                "SECRET",
                r##"(?i)(?:密钥|密鑰|秘钥|秘鑰|私钥|私鑰|金钥|金鑰|令牌|权杖|權杖|授权码|授權碼|秘密鍵|トークン|シークレット|APIキー|アクセスキー|토큰|비밀키|API 키|API키)[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*|は[ \t]*|는[ \t]*)?(?:\\?["'“「])?([A-Za-z0-9_\-./+=~!@#%^&*]{3,63}[A-Za-z0-9_\-/+=~!@#%^&*])"##,
            )
        },
        Rule {
            fold: CJK_COPULAS,
            back: 24,
            ahead: 260,
            at: Some(key_at),
            field: true,
            ..rule!(
                "SECRET",
                r##"(?i)(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|priv[_-]?key|credential|pwd|api[ ]key|access[ ]key|secret[ ]key|key|\bpin(?:[ ]?code)?)(?:\\?["'])?[ \t]*(?:[为為是][ \t]*[:：]?|：)[ \t]*(?:\\?["'“「])?([A-Za-z0-9_\-./+=~!@#%^&*]{3,}[A-Za-z0-9_\-/+=~!@#%^&*])"##,
            )
        },
        Rule {
            markers: &["@"],
            bound: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_%+-",
            ok: Some(real_email),
            at: Some(email_at),
            cat: CAT_PERSONAL,
            ..rule!(
                "EMAIL",
                r##"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"##,
            )
        },
        Rule {
            bound: ALNUM,
            ok: Some(chinese_id),
            cat: CAT_PERSONAL,
            ..rule!(
                "ID_CARD",
                r##"[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]"##,
            )
        },
        Rule {
            bound: ALNUM,
            at: Some(phone_at),
            cat: CAT_PERSONAL,
            ..rule!("PHONE", r##"(?:\+?86[- ]?)?1[3-9]\d{9}"##)
        },
        Rule {
            bound: ALNUM,
            ok: Some(luhn),
            cat: CAT_PERSONAL,
            ..rule!(
                "BANK_CARD",
                r##"[3-6]\d{3}(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?"##,
            )
        },
        // more.go: moreRules.
        Rule {
            cat: "ssn",
            markers: &["-"],
            bound: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-",
            ok: Some(ssn_ok),
            ..rule!("SSN", r##"\d{3}-\d{2}-\d{4}"##)
        },
        Rule {
            cat: "ssn",
            fold: &["ssn", "social"],
            back: 8,
            ahead: 80,
            bound: DIGITS,
            ok: Some(ssn_ok),
            ..rule!(
                "SSN",
                r##"(?i:\bssn|\bsocial[ \t]+security(?:[ \t]+(?:number|no\.?|#))?)["']?[ \t]*(?:[:#=：][ \t]*)?(?:(?i:is)[ \t]+)?["']?(\d{9}|\d{3} \d{2} \d{4})"##,
            )
        },
        Rule {
            cat: "passport",
            any_group: true,
            bound: ALNUM,
            ok: Some(passport_ok),
            fold: &["passport", "reisepass", "护照", "護照", "パスポート"],
            back: 8,
            ahead: 80,
            ..rule!(
                "PASSPORT",
                r##"(?i:\bpassport(?:[ \t]*(?:no\.?|number|num|#))?|\breisepass(?:nummer)?)["']?[ \t]*(?:[:#=：][ \t]*)?(?:(?i:is|was)[ \t]+)?["']?([A-Z0-9]{6,9})|(?:护照(?:号码|号)?|護照(?:號碼|号码|番号)?|パスポート(?:番号)?)[ \t]*(?:[:：=][ \t]*)?(?:是[ \t]*|は[ \t]*)?["']?([A-Z0-9]{6,9})"##,
            )
        },
        Rule {
            cat: "iban",
            bound: ALNUM,
            fix: Some(iban_at),
            ..rule!(
                "IBAN",
                r##"[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,3})?)"##,
            )
        },
        Rule {
            cat: "birthday",
            bound: DIGITS,
            ok: Some(date_ok),
            fold: &[
                "birth",
                "dob",
                "d.o.b",
                "born",
                "geburt",
                "geboren",
                "生日",
                "出生",
                "誕生日",
                "生年月日",
            ],
            back: 16,
            ahead: 80,
            ..rule!(
                "BIRTHDAY",
                r##"(?:(?i:\bdate[ \t]+of[ \t]+birth|\bbirth[ \t_-]?date|\bbirthday|\bdob\b|\bd\.o\.b\.?|\bborn(?:[ \t]+on)?|\bgeburtsdatum|\bgeboren(?:[ \t]+am)?)|生日|出生日期|出生年月日|出生于|出生於|出生|誕生日|生年月日)["']?[ \t]*(?:[:#=：][ \t]*)?(?:(?i:is|was)[ \t]+|是[ \t]*|为[ \t]*|為[ \t]*|は[ \t]*)?["']?(\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{4}[ \t]*年[ \t]*\d{1,2}[ \t]*月[ \t]*\d{1,2}[ \t]*日?|\d{1,2}[-/.]\d{1,2}[-/.]\d{4}|(?i:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?[ \t]+\d{1,2}(?:st|nd|rd|th)?,?[ \t]+\d{4}|\d{1,2}(?:st|nd|rd|th)?[ \t]+(?i:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?,?[ \t]+\d{4})"##,
            )
        },
        Rule {
            cat: "mac",
            bound: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789:-",
            ok: Some(mac_ok),
            ..rule!(
                "MAC",
                r##"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}"##,
            )
        },
        Rule {
            cat: "serial",
            any_group: true,
            bound: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-",
            ok: Some(serial_ok),
            fold: &["serial", "s/n", "sn", "序列", "シリアル", "seriennummer"],
            back: 8,
            ahead: 80,
            ..rule!(
                "SERIAL",
                r##"(?i:\bserial[ \t_-]?(?:number|num|no\.?|#)?|\bs/n|\bsn)(?:[ \t]*\([^)\n]{1,20}\))?["']?[ \t]*[:#=：][ \t]*["']?([A-Za-z0-9][A-Za-z0-9-]{4,39})|(?:序列号|序列號|シリアル番号|(?i:seriennummer))[ \t]*[:：=]?[ \t]*["']?([A-Za-z0-9][A-Za-z0-9-]{4,39})"##,
            )
        },
        Rule {
            cat: "home",
            fix: Some(home_at),
            fold: &["/users/", "/home/"],
            back: 16,
            ahead: 80,
            ..rule!(
                "USERNAME",
                r##"(?:^|[^A-Za-z0-9_.~/\\-])(?:file://)?(?:/mnt/[a-z])?/(?:Users|home)/([^\s/\\:*?"'<>|,;()\[\]{}`$%]{1,64})"##,
            )
        },
        Rule {
            cat: "home",
            any_group: true,
            fix: Some(home_at),
            fold: &["users", "documents and settings"],
            back: 12,
            ahead: 100,
            ..rule!(
                "USERNAME",
                r##"(?:^|[^A-Za-z0-9])[A-Za-z]:(?:\\{1,4}|/)(?i:users|documents and settings)(?:\\{1,4}|/)(?:([A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+)+)(?:\\|/)|([^\s/\\:*?"'<>|,;()\[\]{}`$%]{1,64}))"##,
            )
        },
        Rule {
            cat: "userhost",
            groups: &["USERNAME", "HOSTNAME"],
            group_ok: &[user_ok, host_ok],
            markers: &["@"],
            at: Some(not_package_pin),
            ..rule!(
                "",
                r##"(?m)(?:^|[^A-Za-z0-9._%+-])([a-z_][a-z0-9_.-]{0,31})@([A-Za-z0-9][A-Za-z0-9-]{0,62}(?:\.[A-Za-z0-9-]{1,63})*)(?::[~/]|:[ \t]*$|[ \t]+[~/]|[ \t]*[$%#>][ \t]|[ \t]*[$%#>]$)"##,
            )
        },
        Rule {
            cat: "userhost",
            groups: &["USERNAME", "HOSTNAME"],
            group_ok: &[user_ok, host_ok],
            markers: &["@"],
            at: Some(not_package_pin),
            ..rule!(
                "",
                r##"(?i:\b(?:ssh|scp|sftp|rsync|mosh|ssh-copy-id))\b[^\n@]{0,80}?[ \t"']([a-z_][a-z0-9_.-]{0,31})@([A-Za-z0-9][A-Za-z0-9-]{0,62}(?:\.[A-Za-z0-9-]{1,63})*)"##,
            )
        },
        Rule {
            cat: "userhost",
            any_group: true,
            ok: Some(line_host_ok),
            fold: &["name", "主机", "主機", "計算機", "コンピュータ"],
            ..rule!(
                "HOSTNAME",
                r##"(?m)^[ \t]*["']?(?:(?i:host[ \t_-]?name|computer[ \t_-]?name|machine[ \t_-]?name|device[ \t_-]?name)|主机名|主機名|計算機名|コンピュータ名|コンピューター名)["']?[ \t]*[:=：][ \t]*(?:["']([A-Za-z0-9][A-Za-z0-9-]{0,62}(?:\.[A-Za-z0-9-]{1,63})*)["'][ \t]*[,;]?|([A-Za-z0-9][A-Za-z0-9-]{0,62}(?:\.[A-Za-z0-9-]{1,63})*))[ \t]*$|^[ \t]+HostName[ \t]+([A-Za-z0-9][A-Za-z0-9-]{0,62}(?:\.[A-Za-z0-9-]{1,63})*)[ \t]*$"##,
            )
        },
        Rule {
            cat: "userhost",
            any_group: true,
            ok: Some(line_user_ok),
            at: Some(not_line_ident),
            fold: &["user", "login", "logname", "用户", "用戶", "ユーザー"],
            ..rule!(
                "USERNAME",
                r##"(?m)^[ \t]*["']?(?:(?i:user[ \t_-]?name|login[ \t_-]?name|user|login|logname)|用户名|用戶名|ユーザー名)["']?[ \t]*[:=：][ \t]*(?:["']([A-Za-z0-9_][A-Za-z0-9._-]{0,31})["'][ \t]*[,;]?|([A-Za-z0-9_][A-Za-z0-9._-]{0,31}))[ \t]*$|^[ \t]+User[ \t]+([A-Za-z0-9_][A-Za-z0-9._-]{0,31})[ \t]*$"##,
            )
        },
        Rule {
            cat: "ip",
            markers: &["."],
            at: Some(ipv4_at),
            ..rule!(
                "IP",
                r##"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}"##,
            )
        },
        Rule {
            cat: "ip",
            markers: &[":"],
            bound: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789:_",
            ok: Some(ipv6_ok),
            ..rule!("IP", r##"[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7}"##)
        },
        Rule {
            cat: "bucket",
            groups: &["BUCKET", "BUCKET"],
            group_ok: &[bucket_ok, bucket_ok],
            markers: &["://"],
            ..rule!(
                "",
                r##"(?i:\b(?:s3a?|s3n|gs|oss|cosn?|obs|r2|ks3|bos|tos|az|azure|wasbs?|abfss?)://)([A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?)(?:@([a-z0-9]{3,24})\.(?:blob|dfs)\.core\.windows\.net)?"##,
            )
        },
        Rule {
            cat: "bucket",
            ok: Some(bucket_ok),
            fold: BUCKET_HOSTS,
            back: 128,
            ahead: 32,
            ..rule!(
                "BUCKET",
                r##"(?:^|[^A-Za-z0-9.-])([a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?)\.(?:s3(?:[.-](?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com(?:\.cn)?|s3-accelerate\.amazonaws\.com|storage\.googleapis\.com|oss-[a-z0-9-]+\.aliyuncs\.com|cos\.[a-z0-9-]+\.myqcloud\.com|obs\.[a-z0-9-]+\.myhuaweicloud\.com|r2\.cloudflarestorage\.com|(?:blob|dfs)\.core\.windows\.net|[a-z0-9-]+\.digitaloceanspaces\.com|tos-[a-z0-9-]+\.volces\.com)"##,
            )
        },
        Rule {
            cat: "bucket",
            ok: Some(bucket_ok),
            fold: BUCKET_HOSTS,
            back: 48,
            ahead: 80,
            ..rule!(
                "BUCKET",
                r##"(?:^|[^A-Za-z0-9.-])(?:s3(?:[.-](?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com(?:\.cn)?|storage\.googleapis\.com|storage\.cloud\.google\.com|[a-z0-9]{3,24}\.blob\.core\.windows\.net|oss-[a-z0-9-]+\.aliyuncs\.com|[a-z0-9-]+\.digitaloceanspaces\.com)/([A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?)"##,
            )
        },
        // crypto.go: cryptoRules.
        Rule {
            fold: WALLET_KEY_CUES,
            back: 64,
            ahead: 160,
            bound: ALNUM,
            at: Some(wallet_key_at),
            ..rule!("WALLET_KEY", r##"(?i)0x[0-9a-f]{56,64}|[0-9a-f]{64}"##)
        },
        Rule {
            bound: ALNUM,
            ok: Some(wif_key),
            may: Some(b58_run_51),
            ..rule!("WIF_KEY", r##"[1-9A-HJ-NP-Za-km-z]{51,}"##)
        },
        Rule {
            markers: &["prv"],
            bound: ALNUM,
            ok: Some(bip32_key),
            ..rule!("BIP32_KEY", r##"[xyztuvYZUV]prv[1-9A-HJ-NP-Za-km-z]{107}"##,)
        },
        Rule {
            bound: ALNUM,
            ok: Some(solana_key),
            may: Some(b58_run_85),
            ..rule!("SOLANA_KEY", r##"[1-9A-HJ-NP-Za-km-z]{85,}"##)
        },
        Rule {
            markers: &["["],
            ok: Some(solana_keypair),
            ..rule!(
                "SOLANA_KEYPAIR",
                r##"\[\s*\d{1,3}(?:\s*,\s*\d{1,3}){63}\s*\]"##,
            )
        },
        Rule {
            markers: &["ed25519:"],
            bound: ALNUM,
            ..rule!("NEAR_KEY", r##"ed25519:[1-9A-HJ-NP-Za-km-z]{86,88}"##,)
        },
        Rule {
            markers: &["suiprivkey1"],
            bound: ALNUM,
            ..rule!("SUI_KEY", r##"suiprivkey1[0-9a-z]{58}"##)
        },
        Rule {
            markers: &["-priv-0x"],
            bound: ALNUM,
            ..rule!(
                "APTOS_KEY",
                r##"(?:ed25519|secp256k1)-priv-0x[0-9a-fA-F]{64}"##,
            )
        },
        Rule {
            bound: ALNUM,
            ok: Some(stellar_seed),
            may: Some(base32_run_56),
            ..rule!("STELLAR_KEY", r##"S[A-Z2-7]{55}"##)
        },
        Rule {
            markers: &["nsec1"],
            bound: ALNUM,
            ..rule!("NOSTR_KEY", r##"nsec1[02-9ac-hj-np-z]{58}"##)
        },
        Rule {
            markers: &["AGE-SECRET-KEY-"],
            bound: ALNUM,
            ..rule!("AGE_KEY", r##"AGE-SECRET-KEY-1[0-9A-Z]{58}"##)
        },
        Rule {
            markers: &["secret-extended-key-"],
            bound: ALNUM,
            ..rule!(
                "ZCASH_KEY",
                r##"secret-extended-key-(?:main|test)1[0-9a-z]{150,320}"##,
            )
        },
        Rule {
            fold: SEED_CUES,
            back: 32,
            ahead: 400,
            fix: Some(seed_phrase_at),
            ..rule!(
                "SEED_PHRASE",
                r##"(?i)(?:seed|mnemonic|phrase|recovery|助记词|助記詞|シード|ニーモニック|시드|니모닉)[^.\n]{0,24}?(?:\n[ \t]*)?\b([a-z]{3,8}(?:[ \t]+[a-z]{3,8}){11,40})\b"##,
            )
        },
    ]
});

pub fn all_rules() -> &'static [Rule] {
    ALL_RULES.as_slice()
}

#[cfg(test)]
mod p21_smoke_tests {
    use super::*;
    use crate::predicates as p;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn rules_and_predicates_smoke() {
        assert_eq!(all_rules().len(), 58);
        for rule in all_rules() {
            let _ = rule.re.as_str();
        }
        assert_eq!(
            hex(&p::sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&p::sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        let seed: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        assert_eq!(
            hex(&p::ed25519_public(&seed)),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        assert_eq!(p::base58("11").unwrap(), [0, 0]);
        assert_eq!(p::base58("1z").unwrap(), [0, 57]);
        for (input, len) in [
            ("A", 0),
            ("AA", 1),
            ("AAA", 0),
            ("AAAA", 2),
            ("AAAAA", 3),
            ("AAAAAA", 0),
            ("AAAAAAA", 4),
            ("AAAAAAAA", 5),
            ("AAAAAAAAAAA", 5),
        ] {
            assert_eq!(p::base32_no_padding(input).unwrap().len(), len, "{input}");
        }
        assert!(p::mail_tld("com") && p::mail_tld("za") && p::mail_tld("local"));
        assert!(!p::mail_tld("ck") && !p::mail_tld("fixture"));
        assert!(p::real_email("alice@acme.com"));
        assert!(!p::real_email("git@github.com"));
        assert!(!p::real_email("alice@example.com"));
        assert!(p::chinese_id("11010519491231002X"));
        assert!(p::luhn("4111 1111 1111 1111"));
        assert!(p::thing_named("using Phosphor", 6, 13));
        assert!(!p::thing_named("Mimi said", 0, 4));
        assert_eq!(p::split_name("API_KEY = abc123"), ("API_KEY = ", "abc123"));
        let found = p::field_matches(&all_rules()[16].re, "UI_PASSWORD= UI_TOKEN=t0k3nValue2");
        assert!(found.iter().any(|m| m.len() > 3
            && &"UI_PASSWORD= UI_TOKEN=t0k3nValue2"[m[2] as usize..m[3] as usize]
                == "t0k3nValue2"));
        let phrase = vec!["abandon"; 26].join(" ");
        let (a, b, ok) = p::seed_phrase_at(&phrase, 0, phrase.len());
        assert!(ok && a == 0 && phrase[..b].split(' ').count() == 25);
    }
}

/// The rules Go's `rules` is: magpie's own and the crypto ones, in order.
pub fn rules() -> &'static [Rule] {
    all_rules()
}
