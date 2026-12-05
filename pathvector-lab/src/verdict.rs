//! The run verdict, which fails closed.
//!
//! A scenario declares every assertion it will make before it starts. A run
//! passes only if every declared assertion produced at least one result, every
//! result passed, no result names an undeclared assertion, and nothing went
//! wrong in the harness itself. A declared assertion with no result is a
//! failure, not a skip: an observation that never happened proves nothing.

use std::collections::BTreeMap;

use serde::Serialize;

/// The outcome of one assertion, checked once.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "outcome", content = "reason", rename_all = "snake_case")]
pub enum Outcome {
    Pass,
    /// Failed, with the reason.
    Fail(String),
}

/// One result of one assertion. An assertion checked in every cycle has a
/// result per cycle.
#[derive(Debug, Clone, Serialize)]
pub struct AssertionResult {
    pub id: String,
    /// Which instance this is, e.g. `cycle 3, ipv6`.
    pub context: String,
    #[serde(flatten)]
    pub outcome: Outcome,
    /// When the result was decided, seconds since the Unix epoch.
    pub decided_at: f64,
    /// What it was decided from, relative to the run directory.
    pub evidence: Vec<String>,
}

/// Why a run failed, one entry per cause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum Failure {
    /// A declared assertion failed.
    Failed { id: String, reason: String },
    /// A declared assertion produced no result.
    Missing { id: String },
    /// A result named an assertion the scenario did not declare.
    Undeclared { id: String },
    /// The scenario declared nothing, so nothing could pass.
    NothingDeclared,
}

impl Failure {
    /// The assertion this failure is about, if any.
    #[must_use]
    pub fn assertion(&self) -> Option<&str> {
        match self {
            Failure::Failed { id, .. } | Failure::Missing { id } | Failure::Undeclared { id } => {
                Some(id)
            }
            Failure::NothingDeclared => None,
        }
    }
}

/// Collects the declared assertions and their results.
#[derive(Debug, Default)]
pub struct Verdict {
    declared: Vec<String>,
    results: Vec<AssertionResult>,
}

/// The finished verdict.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub passed: bool,
    pub declared: Vec<String>,
    pub failures: Vec<Failure>,
    pub results: Vec<AssertionResult>,
}

impl Verdict {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares an assertion that must produce at least one result.
    pub fn declare(&mut self, id: &str) {
        if !self.declared.iter().any(|d| d == id) {
            self.declared.push(id.to_owned());
        }
    }

    pub fn record(&mut self, result: AssertionResult) {
        self.results.push(result);
    }

    #[must_use]
    pub fn results(&self) -> &[AssertionResult] {
        &self.results
    }

    /// Decides the run. Never passes a run that declared nothing.
    #[must_use]
    pub fn finish(&self) -> Report {
        let mut failures = Vec::new();
        if self.declared.is_empty() {
            failures.push(Failure::NothingDeclared);
        }
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
        for r in &self.results {
            if !self.declared.iter().any(|d| d == &r.id) {
                failures.push(Failure::Undeclared { id: r.id.clone() });
                continue;
            }
            *seen.entry(&r.id).or_default() += 1;
            if let Outcome::Fail(reason) = &r.outcome {
                failures.push(Failure::Failed {
                    id: r.id.clone(),
                    reason: if r.context.is_empty() {
                        reason.clone()
                    } else {
                        format!("{}: {reason}", r.context)
                    },
                });
            }
        }
        for d in &self.declared {
            if !seen.contains_key(d.as_str()) {
                failures.push(Failure::Missing { id: d.clone() });
            }
        }
        Report {
            passed: failures.is_empty(),
            declared: self.declared.clone(),
            failures,
            results: self.results.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(id: &str, outcome: Outcome) -> AssertionResult {
        AssertionResult {
            id: id.into(),
            context: String::new(),
            outcome,
            decided_at: 0.0,
            evidence: vec![],
        }
    }

    #[test]
    fn every_declared_assertion_passing_passes() {
        let mut v = Verdict::new();
        v.declare("a");
        v.declare("b");
        v.record(result("a", Outcome::Pass));
        v.record(result("b", Outcome::Pass));
        let report = v.finish();
        assert!(report.passed, "{:?}", report.failures);
    }

    #[test]
    fn a_skipped_assertion_fails_the_run() {
        let mut v = Verdict::new();
        v.declare("a");
        v.declare("b");
        v.record(result("a", Outcome::Pass));
        let report = v.finish();
        assert!(!report.passed);
        assert_eq!(report.failures, vec![Failure::Missing { id: "b".into() }]);
    }

    #[test]
    fn one_failing_instance_fails_the_run() {
        let mut v = Verdict::new();
        v.declare("a");
        v.record(result("a", Outcome::Pass));
        v.record(result("a", Outcome::Fail("late".into())));
        let report = v.finish();
        assert!(!report.passed);
        assert_eq!(report.failures[0].assertion(), Some("a"));
    }

    #[test]
    fn an_undeclared_result_fails_the_run() {
        let mut v = Verdict::new();
        v.declare("a");
        v.record(result("a", Outcome::Pass));
        v.record(result("typo", Outcome::Pass));
        assert!(!v.finish().passed);
    }

    #[test]
    fn declaring_nothing_never_passes() {
        let v = Verdict::new();
        let report = v.finish();
        assert!(!report.passed);
        assert_eq!(report.failures, vec![Failure::NothingDeclared]);
    }
}
