//! Merging expanded equipment into the catalog, alarm list, and drivers, and naming
//! expanded entries by their instance in validation findings.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;

use scadar_core::TagCatalogConfig;

use super::equipment_expand::Expanded;
use super::error::ConfigIssue;
use super::model::ServerConfig;
use super::validate::Issues;

/// Labels of the merged entries, to rewrite findings about them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Origins {
    /// Index of the first expanded entry of `alarms`.
    alarms_from: usize,
    /// Labels of the expanded alarms, in order.
    alarms: Vec<String>,
    /// Per driver index: first expanded point and the labels of the expanded points.
    points: BTreeMap<usize, (usize, Vec<String>)>,
}

/// Where an entry came from, for collision findings.
fn source<K: Eq + Hash>(map: &HashMap<K, Option<usize>>, key: &K) -> Option<String> {
    map.get(key).map(|s| match s {
        None => "the catalog".to_owned(),
        Some(k) => format!("equipment[{k}]"),
    })
}

/// Append `expanded` to `cfg` and `catalog`, refusing entries that collide with
/// hand-written ones or with another instance.
pub(super) fn merge(
    expanded: Expanded,
    cfg: &mut ServerConfig,
    catalog: &mut TagCatalogConfig,
    out: &mut Issues,
) -> Origins {
    let total = catalog.tags.len().saturating_add(expanded.tags.len());
    let mut names: HashMap<String, Option<usize>> = HashMap::with_capacity(total);
    let mut ids: HashMap<u32, Option<usize>> = HashMap::with_capacity(total);
    for t in &catalog.tags {
        names.insert(t.name.clone(), None);
        ids.insert(t.id, None);
    }
    for e in expanded.tags {
        let (i, name, id) = (e.instance, e.tag.name.clone(), e.tag.id);
        if let Some(other) = source(&names, &name) {
            out.add(
                format!("equipment[{i}].id"),
                format!("tag '{name}' collides with tag '{name}' of {other}"),
            );
        } else if let Some(other) = source(&ids, &id) {
            out.add(
                format!("equipment[{i}].tag_base"),
                format!("tag id {id} of '{name}' collides with tag id {id} of {other}"),
            );
        } else {
            names.insert(name, Some(i));
            ids.insert(id, Some(i));
            catalog.tags.push(e.tag);
        }
    }

    let mut origins = Origins {
        alarms_from: cfg.alarms.len(),
        ..Origins::default()
    };
    let hand: HashMap<String, usize> = cfg
        .alarms
        .iter()
        .enumerate()
        .map(|(n, a)| (a.tag.clone(), n))
        .collect();
    for e in expanded.alarms {
        if let Some(n) = hand.get(&e.alarm.tag) {
            out.add(
                &e.label,
                format!("alarm on '{}' collides with alarms[{n}]", e.alarm.tag),
            );
            continue;
        }
        cfg.alarms.push(e.alarm);
        origins.alarms.push(e.label);
    }

    // Per driver: hand-written point tag to its index.
    let hand: Vec<HashMap<String, usize>> = cfg
        .drivers
        .iter()
        .map(|d| {
            d.points
                .iter()
                .enumerate()
                .map(|(n, pt)| (pt.tag.clone(), n))
                .collect()
        })
        .collect();
    for e in expanded.points {
        let collides = hand
            .get(e.driver)
            .and_then(|tags| tags.get(e.point.tag.as_str()));
        if let Some(n) = collides {
            out.add(
                &e.label,
                format!(
                    "point of '{}' collides with drivers[{}].points[{n}]",
                    e.point.tag, e.driver
                ),
            );
            continue;
        }
        let Some(driver) = cfg.drivers.get_mut(e.driver) else {
            continue;
        };
        let (_, labels) = origins
            .points
            .entry(e.driver)
            .or_insert_with(|| (driver.points.len(), Vec::new()));
        driver.points.push(e.point);
        labels.push(e.label);
    }
    origins
}

/// `N` and the text after `]` when `s` starts with `prefix` `N]`.
fn index_after<'a>(s: &'a str, prefix: &str) -> Option<(usize, &'a str)> {
    let rest = s.strip_prefix(prefix)?;
    let (n, rest) = rest.split_once(']')?;
    Some((n.parse().ok()?, rest))
}

impl Origins {
    fn alarm(&self, n: usize) -> Option<&String> {
        self.alarms.get(n.checked_sub(self.alarms_from)?)
    }

    fn point(&self, driver: usize, n: usize) -> Option<&String> {
        let (from, labels) = self.points.get(&driver)?;
        labels.get(n.checked_sub(*from)?)
    }

    /// In a finding about `driver`, which has expanded points, write each `points[N]` as
    /// the label of an expanded point or as `drivers[d].points[N]` for a hand-written one.
    fn points_in(&self, driver: usize, message: &str) -> String {
        let mut out = String::with_capacity(message.len());
        let mut rest = message;
        while let Some(at) = rest.find("points[") {
            let (head, tail) = rest.split_at(at);
            out.push_str(head);
            match index_after(tail, "points[") {
                Some((n, after)) => {
                    match self.point(driver, n) {
                        Some(label) => out.push_str(label),
                        None => out.push_str(&format!("drivers[{driver}].points[{n}]")),
                    }
                    rest = after;
                }
                None => {
                    out.push_str("points[");
                    rest = tail.get("points[".len()..).unwrap_or_default();
                }
            }
        }
        out.push_str(rest);
        out
    }

    /// Rewrite a finding about an expanded alarm or point to name its instance.
    fn rewrite(&self, issue: ConfigIssue) -> ConfigIssue {
        if let Some((n, rest)) = index_after(&issue.path, "alarms[")
            && let Some(label) = self.alarm(n)
        {
            return ConfigIssue {
                path: format!("{label}{rest}"),
                message: issue.message,
            };
        }
        let Some((d, rest)) = index_after(&issue.path, "drivers[") else {
            return issue;
        };
        if !self.points.contains_key(&d) {
            return issue;
        }
        let message = self.points_in(d, &issue.message);
        let path = match index_after(rest, ".points[") {
            Some((n, tail)) => match self.point(d, n) {
                Some(label) => format!("{label}{tail}"),
                None => issue.path,
            },
            None => issue.path,
        };
        ConfigIssue { path, message }
    }

    /// Rewrite every finding about an expanded entry to name its instance.
    pub(super) fn remap(&self, issues: Vec<ConfigIssue>) -> Vec<ConfigIssue> {
        issues.into_iter().map(|i| self.rewrite(i)).collect()
    }
}
