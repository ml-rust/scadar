use std::collections::BTreeMap;
use std::path::PathBuf;

use scadar_core::TagDataType;
use serde::Deserialize;

/// IEC 60870-5-104 default TCP port.
pub const IEC104_DEFAULT_PORT: u16 = 2404;

/// Largest information object address: 3 octets.
pub const IEC104_MAX_IOA: u32 = 0x00FF_FFFF;

/// Largest timer value the standard allows, in milliseconds (255 s).
pub const IEC104_MAX_TIMER_MS: u64 = 255_000;

/// Largest `k` or `w`: half the 15-bit sequence space.
pub const IEC104_MAX_WINDOW: u16 = 32_767;

/// Monitor-direction information type of an IEC 104 point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Iec104PointType {
    /// Single point, `M_SP_NA_1` or `M_SP_TB_1`.
    Single,
    /// Double point, `M_DP_NA_1` or `M_DP_TB_1`.
    Double,
    /// Normalized measured value, `M_ME_NA_1`, `M_ME_TD_1`, or `M_ME_ND_1`.
    Normalized,
    /// Scaled measured value, `M_ME_NB_1` or `M_ME_TE_1`.
    Scaled,
    /// Short floating point measured value, `M_ME_NC_1` or `M_ME_TF_1`.
    Float,
    /// Integrated total, `M_IT_NA_1` or `M_IT_TB_1`.
    Counter,
}

impl Iec104PointType {
    /// True when a catalog tag of type `tag` can hold this point's value.
    #[must_use]
    pub const fn accepts(self, tag: TagDataType) -> bool {
        matches!(
            (self, tag),
            (
                Self::Single | Self::Double,
                TagDataType::Bool | TagDataType::Int
            ) | (
                Self::Normalized | Self::Scaled | Self::Float | Self::Counter,
                TagDataType::Float
            ) | (Self::Scaled | Self::Counter, TagDataType::Int)
        )
    }
}

/// Control-direction command type of an IEC 104 point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Iec104Command {
    /// Single command, `C_SC_NA_1`.
    Single,
    /// Double command, `C_DC_NA_1`.
    Double,
    /// Set point command, short floating point, `C_SE_NC_1`.
    SetpointFloat,
}

impl Iec104Command {
    /// True when a catalog tag of type `tag` can be written with this command.
    #[must_use]
    pub const fn accepts(self, tag: TagDataType) -> bool {
        matches!(
            (self, tag),
            (
                Self::Single | Self::Double,
                TagDataType::Bool | TagDataType::Int
            ) | (Self::SetpointFloat, TagDataType::Float | TagDataType::Int)
        )
    }
}

const fn default_scale() -> f64 {
    1.0
}

/// One IEC 104 information object bound to a catalog tag.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Iec104PointSpec {
    /// Catalog tag name.
    pub tag: String,
    /// Information object address of the monitored value, 0 to 16777215.
    pub ioa: u32,
    /// Monitor-direction information type.
    #[serde(rename = "type")]
    pub kind: Iec104PointType,
    /// Command sent for a control write; absent means the point is read-only.
    #[serde(default)]
    pub command: Option<Iec104Command>,
    /// Information object address of the command; default `ioa`.
    #[serde(default)]
    pub command_ioa: Option<u32>,
    /// Engineering value = raw * scale + offset, float tags only; default 1.0.
    #[serde(default = "default_scale")]
    pub scale: f64,
    /// Engineering offset, float tags only; default 0.0.
    #[serde(default)]
    pub offset: f64,
}

/// IEC 62351-3 TLS settings, all PEM files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Iec104Tls {
    /// CA certificates trusted for the station; default the operating system's roots.
    #[serde(default)]
    pub ca: Option<PathBuf>,
    /// Client certificate chain, leaf first; set with `key`.
    #[serde(default)]
    pub cert: Option<PathBuf>,
    /// Private key of `cert`; mode 0600 or tighter on unix.
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// Name checked against the station certificate; default the endpoint host.
    #[serde(default)]
    pub server_name: Option<String>,
}

const fn default_k() -> u16 {
    12
}
const fn default_w() -> u16 {
    8
}
const fn default_t0() -> u64 {
    30_000
}
const fn default_t1() -> u64 {
    15_000
}
const fn default_t2() -> u64 {
    10_000
}
const fn default_t3() -> u64 {
    20_000
}
const fn default_true() -> bool {
    true
}

/// IEC 60870-5-104 controlling-station settings of a `kind: iec104` driver.
///
/// The ASDU profile is fixed to the standard 104 sizes: common address 2 octets, cause of
/// transmission 2 octets, information object address 3 octets.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Iec104Spec {
    /// Common address of ASDU of the station, 1 to 65534.
    pub common_address: u16,
    /// Originator address sent in commands; default 0.
    #[serde(default)]
    pub originator: u8,
    /// Most unacknowledged I-frames sent before waiting; default 12.
    #[serde(default = "default_k")]
    pub k: u16,
    /// Received I-frames acknowledged at the latest; default 8.
    #[serde(default = "default_w")]
    pub w: u16,
    /// Connection establishment timeout t0 in milliseconds; default 30000.
    #[serde(default = "default_t0")]
    pub t0_ms: u64,
    /// Send or test acknowledgement timeout t1 in milliseconds; default 15000.
    #[serde(default = "default_t1")]
    pub t1_ms: u64,
    /// Acknowledgement delay t2 in milliseconds, below t1; default 10000.
    #[serde(default = "default_t2")]
    pub t2_ms: u64,
    /// Idle time before a test frame t3 in milliseconds; default 20000.
    #[serde(default = "default_t3")]
    pub t3_ms: u64,
    /// Period of general interrogation after the first one at link start; default none.
    #[serde(default)]
    pub interrogation_ms: Option<u64>,
    /// Period of counter interrogation; default none.
    #[serde(default)]
    pub counter_interrogation_ms: Option<u64>,
    /// Send clock synchronization at link start; default false.
    #[serde(default)]
    pub clock_sync: bool,
    /// Wait for activation termination after a command is confirmed; default true.
    #[serde(default = "default_true")]
    pub await_termination: bool,
    /// Allow commands in an HA pair even though IEC 104 has no fence register; default false.
    #[serde(default)]
    pub unfenced_writes: bool,
    /// IEC 62351-3 TLS; absent means plain TCP.
    #[serde(default)]
    pub tls: Option<Iec104Tls>,
    /// Points.
    #[serde(default)]
    pub points: Vec<Iec104PointSpec>,
}

/// Host and port of an IEC 104 endpoint `host`, `host:port`, or `[v6]:port`; the port
/// defaults to [`IEC104_DEFAULT_PORT`]. `None` when the endpoint is malformed.
#[must_use]
pub fn iec104_endpoint(raw: &str) -> Option<(String, u16)> {
    if raw.is_empty() || raw.contains(['/', '?', '#', '@']) || raw.chars().any(char::is_whitespace)
    {
        return None;
    }
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        match tail {
            "" => (host, None),
            _ => (host, Some(tail.strip_prefix(':')?)),
        }
    } else {
        match raw.split_once(':') {
            Some((h, p)) if !p.contains(':') => (h, Some(p)),
            Some(_) => return None,
            None => (raw, None),
        }
    };
    let port = match port {
        Some(p) => p.parse::<u16>().ok().filter(|p| *p > 0)?,
        None => IEC104_DEFAULT_PORT,
    };
    (!host.is_empty()).then(|| (host.to_owned(), port))
}

impl Iec104Spec {
    /// Every rule broken by these settings as `(path below iec104, message)`. `tag_type`
    /// returns the catalog type of a tag name, `None` for an unknown tag.
    #[must_use]
    pub fn problems(
        &self,
        tag_type: impl Fn(&str) -> Option<TagDataType>,
    ) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        let mut add = |path: String, msg: &str| out.push((path, msg.to_owned()));
        if self.common_address == 0 || self.common_address == u16::MAX {
            add("common_address".into(), "must be between 1 and 65534");
        }
        if self.k == 0 || self.k > IEC104_MAX_WINDOW {
            add("k".into(), "must be between 1 and 32767");
        }
        if self.w == 0 || self.w > self.k {
            add("w".into(), "must be between 1 and k");
        }
        for (name, v) in [
            ("t0_ms", self.t0_ms),
            ("t1_ms", self.t1_ms),
            ("t2_ms", self.t2_ms),
            ("t3_ms", self.t3_ms),
        ] {
            if v == 0 || v > IEC104_MAX_TIMER_MS {
                add(name.into(), "must be between 1 and 255000");
            }
        }
        if self.t2_ms >= self.t1_ms {
            add("t2_ms".into(), "must be less than t1_ms");
        }
        for (name, v) in [
            ("interrogation_ms", self.interrogation_ms),
            ("counter_interrogation_ms", self.counter_interrogation_ms),
        ] {
            if v.is_some_and(|v| !(1_000..=86_400_000).contains(&v)) {
                add(name.into(), "must be between 1000 and 86400000");
            }
        }
        if let Some(tls) = &self.tls {
            if tls.cert.is_some() != tls.key.is_some() {
                add("tls".into(), "set cert and key together");
            }
            if tls
                .server_name
                .as_deref()
                .is_some_and(|n| n.trim().is_empty())
            {
                add("tls.server_name".into(), "must not be empty");
            }
        }
        self.point_problems(&tag_type, &mut add);
        out
    }

    fn point_problems(
        &self,
        tag_type: &impl Fn(&str) -> Option<TagDataType>,
        add: &mut impl FnMut(String, &str),
    ) {
        let mut tags: BTreeMap<&str, usize> = BTreeMap::new();
        let mut ioas: BTreeMap<u32, usize> = BTreeMap::new();
        let mut command_ioas: BTreeMap<u32, usize> = BTreeMap::new();
        for (j, pt) in self.points.iter().enumerate() {
            let pp = format!("points[{j}]");
            let ty = tag_type(&pt.tag);
            match ty {
                None => add(format!("{pp}.tag"), "unknown tag"),
                Some(_) if tags.insert(&pt.tag, j).is_some() => {
                    add(format!("{pp}.tag"), "duplicate tag in this driver");
                }
                Some(_) => {}
            }
            if pt.ioa > IEC104_MAX_IOA {
                add(format!("{pp}.ioa"), "must be between 0 and 16777215");
            } else if ioas.insert(pt.ioa, j).is_some() {
                add(format!("{pp}.ioa"), "duplicate ioa in this driver");
            }
            if !pt.scale.is_finite() || pt.scale == 0.0 {
                add(format!("{pp}.scale"), "must be finite and non-zero");
            }
            if !pt.offset.is_finite() {
                add(format!("{pp}.offset"), "must be finite");
            }
            let Some(ty) = ty else { continue };
            if !pt.kind.accepts(ty) {
                add(format!("{pp}.type"), "does not fit the catalog tag type");
            }
            let scaled = pt.scale != 1.0 || pt.offset != 0.0;
            if scaled && ty != TagDataType::Float {
                add(
                    format!("{pp}.scale"),
                    "scale and offset apply to float tags only",
                );
            }
            match pt.command {
                Some(cmd) => {
                    if !cmd.accepts(ty) {
                        add(format!("{pp}.command"), "does not fit the catalog tag type");
                    }
                    let cioa = pt.command_ioa.unwrap_or(pt.ioa);
                    if cioa > IEC104_MAX_IOA {
                        add(
                            format!("{pp}.command_ioa"),
                            "must be between 0 and 16777215",
                        );
                    } else if command_ioas.insert(cioa, j).is_some() {
                        add(
                            format!("{pp}.command_ioa"),
                            "duplicate command ioa in this driver",
                        );
                    }
                }
                None if pt.command_ioa.is_some() => {
                    add(format!("{pp}.command_ioa"), "only with command");
                }
                None => {}
            }
        }
    }
}
