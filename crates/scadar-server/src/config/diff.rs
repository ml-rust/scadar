use std::collections::BTreeSet;
use std::fmt::{Debug, Write};

use serde::Serialize;

use super::diff_sections::{alarms, drivers, other, tags};
use super::load::LoadedConfig;

/// Area of the configuration a change belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeGroup {
    /// Tag catalog entry.
    Tag,
    /// Alarm limit entry.
    Alarm,
    /// Field driver or one of its points.
    Driver,
    /// Tag write policy or select-before-operate settings.
    WritePolicy,
    /// Any other section.
    Other,
}

impl ChangeGroup {
    /// Stable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tag => "tag",
            Self::Alarm => "alarm",
            Self::Driver => "driver",
            Self::WritePolicy => "write-policy",
            Self::Other => "other",
        }
    }
}

/// Review class of a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeClass {
    /// No effect on process values, alarms, control, or security; one engineer may apply it.
    Safe,
    /// Changes values, alarms, control, or security; a second engineer must approve it.
    Sensitive,
}

/// What a change does to an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// The entry is new.
    Added,
    /// The entry is gone.
    Removed,
    /// A field of the entry changed.
    Changed,
}

/// How a running node takes up a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyMode {
    /// Swapped into the running engine.
    Hot,
    /// The driver it belongs to is restarted; other drivers keep running.
    DriverRestart,
    /// Only a node restart picks it up; a running node refuses to stage it.
    NodeRestart,
}

/// One difference between two configurations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigChange {
    /// Area.
    pub group: ChangeGroup,
    /// Entry: tag name, alarm tag, driver id, or section name.
    pub subject: String,
    /// Field within the entry; `None` for a whole entry.
    pub field: Option<String>,
    /// Added, removed, or changed.
    pub kind: ChangeKind,
    /// Previous value, when the field has a plain value.
    pub old: Option<String>,
    /// New value, when the field has a plain value.
    pub new: Option<String>,
    /// Review class.
    pub class: ChangeClass,
    /// How a running node applies it.
    pub apply: ApplyMode,
}

/// Every difference between a current and a new configuration, ordered by group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ConfigDiff {
    /// Changes, grouped by [`ChangeGroup`].
    pub changes: Vec<ConfigChange>,
}

/// Collects changes; shared by the section comparers.
#[derive(Debug, Default)]
pub(super) struct Collector {
    pub(super) changes: Vec<ConfigChange>,
}

/// Plain text of a value: `Some(x)` shows as `x`, `None` as `unset`.
fn show<T: Debug>(value: &T) -> String {
    let text = format!("{value:?}");
    if text == "None" {
        return "unset".to_owned();
    }
    match text.strip_prefix("Some(").and_then(|t| t.strip_suffix(')')) {
        Some(inner) => inner.to_owned(),
        None => text,
    }
}

/// Group, class, and apply mode shared by the changes of one field kind.
#[derive(Debug, Clone, Copy)]
pub(super) struct Rule {
    pub(super) group: ChangeGroup,
    pub(super) class: ChangeClass,
    pub(super) apply: ApplyMode,
}

impl Rule {
    /// Rule from its parts.
    pub(super) const fn new(group: ChangeGroup, class: ChangeClass, apply: ApplyMode) -> Self {
        Self {
            group,
            class,
            apply,
        }
    }
}

impl Collector {
    fn push(&mut self, rule: Rule, subject: &str, field: Option<&str>, kind: ChangeKind) {
        self.changes.push(ConfigChange {
            group: rule.group,
            subject: subject.to_owned(),
            field: field.map(str::to_owned),
            kind,
            old: None,
            new: None,
            class: rule.class,
            apply: rule.apply,
        });
    }

    /// Record a whole entry, or a keyed `field` such as one point, added or removed.
    pub(super) fn entry(
        &mut self,
        rule: Rule,
        subject: &str,
        field: Option<&str>,
        kind: ChangeKind,
    ) {
        self.push(rule, subject, field, kind);
    }

    /// Record `field` when `old` and `new` differ.
    pub(super) fn field<T: Debug + PartialEq>(
        &mut self,
        rule: Rule,
        subject: &str,
        field: &str,
        old: &T,
        new: &T,
    ) {
        if old == new {
            return;
        }
        self.push(rule, subject, Some(field), ChangeKind::Changed);
        if let Some(last) = self.changes.last_mut() {
            last.old = Some(show(old));
            last.new = Some(show(new));
        }
    }

    /// Record that a section changed, without its values (they may name secret sources).
    pub(super) fn section<T: PartialEq>(&mut self, rule: Rule, name: &str, old: &T, new: &T) {
        if old != new {
            self.push(rule, name, None, ChangeKind::Changed);
        }
    }
}

impl ConfigDiff {
    /// Compare two validated configurations and their catalogs.
    #[must_use]
    pub fn between(old: &LoadedConfig, new: &LoadedConfig) -> Self {
        let mut c = Collector::default();
        tags(&mut c, &old.catalog, &new.catalog);
        alarms(&mut c, &old.config.alarms, &new.config.alarms);
        drivers(&mut c, &old.config.drivers, &new.config.drivers);
        other(&mut c, &old.config, &new.config);
        let mut changes = c.changes;
        changes.sort_by_key(|ch| ch.group);
        Self { changes }
    }

    /// True when the configurations match.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// True when any change is [`ChangeClass::Sensitive`].
    #[must_use]
    pub fn sensitive(&self) -> bool {
        self.changes
            .iter()
            .any(|c| c.class == ChangeClass::Sensitive)
    }

    /// Changes a running node cannot take up without a restart.
    pub fn needs_node_restart(&self) -> impl Iterator<Item = &ConfigChange> {
        self.changes
            .iter()
            .filter(|c| c.apply == ApplyMode::NodeRestart)
    }

    /// Ids of drivers that must restart to take up the changes.
    #[must_use]
    pub fn restarted_drivers(&self) -> BTreeSet<String> {
        self.changes
            .iter()
            .filter(|c| c.apply == ApplyMode::DriverRestart)
            .map(|c| c.subject.clone())
            .collect()
    }

    /// Human-readable report, one line per change under a heading per group.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        if self.is_empty() {
            out.push_str("no changes\n");
            return out;
        }
        let sensitive = self
            .changes
            .iter()
            .filter(|c| c.class == ChangeClass::Sensitive)
            .count();
        let _ = writeln!(
            out,
            "{} change(s), {sensitive} sensitive{}",
            self.changes.len(),
            if sensitive > 0 {
                "; applying needs approval by a second engineer"
            } else {
                ""
            }
        );
        let restart = self.needs_node_restart().count();
        if restart > 0 {
            let _ = writeln!(
                out,
                "{restart} change(s) require a node restart; a running node refuses them"
            );
        }
        let mut group = None;
        for ch in &self.changes {
            if group != Some(ch.group) {
                group = Some(ch.group);
                let _ = writeln!(out, "\n[{}]", ch.group.as_str());
            }
            render_line(&mut out, ch);
        }
        out
    }
}

fn render_line(out: &mut String, ch: &ConfigChange) {
    let sym = match ch.kind {
        ChangeKind::Added => '+',
        ChangeKind::Removed => '-',
        ChangeKind::Changed => '~',
    };
    let mut what = ch.subject.clone();
    if let Some(field) = &ch.field {
        let _ = write!(what, " {field}");
    }
    if let (Some(old), Some(new)) = (&ch.old, &ch.new) {
        let _ = write!(what, ": {old} -> {new}");
    }
    let class = match ch.class {
        ChangeClass::Safe => "safe",
        ChangeClass::Sensitive => "sensitive",
    };
    let apply = match ch.apply {
        ApplyMode::Hot => "",
        ApplyMode::DriverRestart => ", restarts driver",
        ApplyMode::NodeRestart => ", requires node restart",
    };
    let _ = writeln!(out, "  {sym} {what}  [{class}{apply}]");
}
