use super::*;
use lico_a4aa_bridge::profile_custody as va;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Receipt {
    requested_agent: String,
    pub resolved_agent: String,
    pub resolved_model: Option<String>,
    pin_agent: bool,
    five_hour_used_percent: Option<f64>,
    hops: Vec<Hop>,
}
#[derive(Serialize, Deserialize)]
struct Hop {
    from: String,
    to: String,
    reason: Reason,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    AuxiliaryLoad,
    QuotaLimit,
    QuotaRefusal,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Route {
    pub receipt: Receipt,
    excluded: Option<String>,
    pub effort: Option<String>,
    usage: BTreeMap<String, f64>,
}

fn quota(snapshot: &Value) -> Option<f64> {
    snapshot["windows"]
        .as_array()?
        .iter()
        .filter(|w| w["windowMinutes"] == 300 || w["label"] == "5h")
        .filter_map(|w| w["usedPercent"].as_f64())
        .max_by(f64::total_cmp)
}
fn quotas() -> BTreeMap<String, f64> {
    crate::domain::provider_quota::cached_snapshots()
        .into_iter()
        .filter_map(|(name, s)| Some((name.to_owned(), quota(&s)?)))
        .collect()
}

fn candidate(id: &str) -> (Option<String>, Option<String>) {
    let model = match id {
        "codex" => "gpt-6.3-astra",
        "devin" => "swe-2-1-high",
        _ => return (None, None),
    };
    (Some(model.into()), Some("high".into()))
}

pub(super) fn resolve(
    store: &ConversationStore,
    args: &Map<String, Value>,
    actor: &PrismActor,
) -> Result<Route> {
    let requested = required_str(args, "agentId")?;
    let mut author = match actor {
        PrismActor::Member { provider, .. } => Some(provider.clone()),
        PrismActor::Owner => None,
    };
    if requested == "role:reviewer"
        && let Some(id) = args
            .get("dependsOn")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
    {
        author = store
            .prism_run(required_str(args, "conversationId")?, id, actor)?
            .map(|run| run.agent_id);
    }
    let mut route = Route::choose(
        requested,
        author.as_deref(),
        args.get("pinAgent") == Some(&Value::Bool(true)),
        quotas(),
    )?;
    if !requested.starts_with("role:") && route.receipt.hops.is_empty() {
        route.receipt.resolved_model =
            optional_str(args, "model").map(|m| normalize_model_alias(requested, m));
        route.effort = optional_str(args, "reasoningEffort").map(str::to_owned);
    }
    Ok(route)
}

impl Route {
    pub fn reviewer(author: &str) -> Result<Self> {
        Self::choose("role:reviewer", Some(author), false, quotas())
    }
    fn choose(
        requested: &str,
        author: Option<&str>,
        pin_agent: bool,
        usage: BTreeMap<String, f64>,
    ) -> Result<Self> {
        let id = match requested {
            "role:primary" | "role:auxiliary" => "codex",
            "role:reviewer" if author.is_some_and(|a| a.eq_ignore_ascii_case("devin")) => "codex",
            "role:reviewer" => "devin",
            other if other.starts_with("role:") => return Err(anyhow!("subagent_target_invalid")),
            other => other,
        };
        let (model, effort) = candidate(id);
        let percent = usage.get(id).copied();
        let mut route = Self {
            receipt: Receipt {
                requested_agent: requested.into(),
                resolved_agent: id.into(),
                resolved_model: model,
                pin_agent,
                five_hour_used_percent: percent,
                hops: vec![],
            },
            effort,
            usage,
            excluded: if requested == "role:reviewer" {
                author.map(str::to_owned)
            } else {
                None
            },
        };
        if requested == "role:auxiliary" && percent.is_some_and(|v| (80.0..95.0).contains(&v)) {
            route.select("devin".into(), Reason::AuxiliaryLoad);
        }
        if !pin_agent
            && route
                .usage
                .get(&route.receipt.resolved_agent)
                .is_some_and(|v| *v >= 95.0)
        {
            route.next(Reason::QuotaLimit)?;
        }
        Ok(route)
    }

    fn select(&mut self, id: String, reason: Reason) {
        let old = std::mem::replace(&mut self.receipt.resolved_agent, id.clone());
        (self.receipt.resolved_model, self.effort) = candidate(&id);
        self.receipt.hops.push(Hop {
            from: old,
            to: id,
            reason,
        });
    }

    fn next(&mut self, reason: Reason) -> Result<bool> {
        let current = &self.receipt.resolved_agent;
        let chain = virtual_chain(current)?
            .unwrap_or_else(|| vec![("devin".into(), None), ("claude-code".into(), None)]);
        for (id, model) in chain {
            if id.eq_ignore_ascii_case(current)
                || self
                    .excluded
                    .as_ref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(&id))
                || self.receipt.hops.iter().any(|hop| hop.from == id)
                || self.usage.get(&id).is_some_and(|v| *v >= 95.0)
            {
                continue;
            }
            self.select(id, reason);
            if model.is_some() {
                self.receipt.resolved_model = model;
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub fn retry(&mut self, reply: &Value) -> Result<bool> {
        if self.receipt.pin_agent || reply["ok"] != false {
            return Ok(false);
        }
        let error = &reply["error"];
        if !(reply["statusCode"] == 429
            || error["statusCode"] == 429
            || matches!(
                error["code"].as_str(),
                Some(
                    "429"
                        | "quota_exhausted"
                        | "rate_limit_exceeded"
                        | "insufficient_quota"
                        | "quota_exceeded"
                )
            ))
        {
            return Ok(false);
        }
        let mut usage = lico_conversation::store::rotation::Usage::default();
        for value in [reply, error, &reply["continuityUsage"]] {
            crate::domain::assistant_continuity::rotation::observe(&mut usage, value);
        }
        if !usage.modified_files.is_empty()
            || reply["output"]
                .as_str()
                .is_some_and(|v| !v.trim().is_empty())
        {
            return Ok(false);
        }
        self.next(Reason::QuotaRefusal)
    }

    pub fn apply(&self, args: &mut Map<String, Value>) {
        args.insert("agentId".into(), json!(self.receipt.resolved_agent));
        for (key, value) in [
            ("model", &self.receipt.resolved_model),
            ("reasoningEffort", &self.effort),
        ] {
            if let Some(v) = value {
                args.insert(key.into(), json!(v));
            } else {
                args.remove(key);
            }
        }
    }
}

type Chain = Vec<(String, Option<String>)>;
fn virtual_chain(agent: &str) -> Result<Option<Chain>> {
    let root = lico_foundation::platform::paths::virtual_agent_home_read_only()?;
    let Some(binding) = va::discover_virtual_roles(&root)
        .into_iter()
        .filter(|v| v.host_agent_id == agent && v.id.starts_with(va::VIRTUAL_BINDING_PREFIX))
        .min_by_key(|v| v.slug != agent)
    else {
        return Ok(None);
    };
    let selector = va::parse_virtual_selector(&binding.id)
        .ok_or_else(|| anyhow!("subagent_target_invalid"))?;
    let chain = va::resolve_custody_chain(
        &root,
        selector,
        None,
        va::shared_cooldown_book(),
        |name, _| Some(name.into()),
    )
    .map_err(|_| anyhow!("prism_contract_unavailable"))?;
    Ok(Some(
        chain
            .into_iter()
            .map(|entry| {
                let p = entry.agent.profile();
                (va::to_licoup_agent_id(&p.agent).to_owned(), p.model.clone())
            })
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn role_thresholds_and_heterogeneous_review() {
        let choose = |role, author, used, pin| {
            Route::choose(role, author, pin, BTreeMap::from([("codex".into(), used)]))
                .unwrap()
                .receipt
        };
        assert_eq!(
            quota(
                &json!({"windows":[{"windowMinutes":300,"usedPercent":80.0},{"label":"week","usedPercent":100}]})
            ),
            Some(80.0)
        );
        assert_eq!(
            quota(&json!({"windows":[{"label":"5h","usedPercent":94}]})),
            Some(94.)
        );
        assert_eq!(
            choose("role:primary", None, 85., false).resolved_agent,
            "codex"
        );
        assert_eq!(
            choose("role:reviewer", Some("codex"), 0., false).resolved_agent,
            "devin"
        );
        assert_eq!(
            choose("role:reviewer", Some("devin"), 0., false).resolved_agent,
            "codex"
        );
        for (used, expected) in [
            (79.9, "codex"),
            (80., "devin"),
            (94.9, "devin"),
            (95., "devin"),
        ] {
            assert_eq!(
                choose("role:auxiliary", None, used, false).resolved_agent,
                expected
            );
        }
        assert_eq!(
            choose("role:primary", None, 95., true).resolved_agent,
            "codex"
        );
        assert_eq!(choose("role:primary", None, 95., false).hops.len(), 1);
    }
}
