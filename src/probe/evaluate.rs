//! The conclusion of a probe, as a pure function of its recorded exchanges.
//!
//! A refusal proves nothing when the session is dead, and a match proves nothing when the marker
//! appears everywhere. The controls are therefore judged first, and whatever they do not support is
//! [`ProbeOutcome::Inconclusive`] and never a pass.

use std::fmt;

use serde::Serialize;

use super::plan::IdentityName;

/// Who made a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum Actor {
    /// An identity of the probe file.
    Identity(IdentityName),
    /// A visitor without any credential.
    Anonymous,
}

impl fmt::Display for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(name) => write!(f, "Identity {name}"),
            Self::Anonymous => f.write_str("A visitor without identity"),
        }
    }
}

/// Whether a marker was in the body of an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkerObservation {
    /// The body contains the marker.
    Present,
    /// The whole body was read and does not contain the marker.
    Absent,
    /// The body was cut before the marker was found.
    Unknown,
}

/// The purpose of a request within a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStep {
    /// Control: the resource exists and the owner can read it.
    OwnerReadsResource,
    /// Control: the session of the other identity works.
    OtherReadsOwnResource,
    /// Control: the application does not show the marker for any identifier.
    OtherReadsMissingResource,
    /// Attempt: the other identity asks for the resource.
    OtherReadsResource,
    /// Attempt: a visitor without identity asks for the resource.
    AnonymousReadsResource,
}

impl ProbeStep {
    /// The requests that must hold before an attempt means anything.
    pub const CONTROLS: [Self; 3] = [
        Self::OwnerReadsResource,
        Self::OtherReadsOwnResource,
        Self::OtherReadsMissingResource,
    ];

    /// The requests that access control should refuse.
    pub const ATTEMPTS: [Self; 2] = [Self::OtherReadsResource, Self::AnonymousReadsResource];

    /// Every step of a complete pass.
    pub const ALL: [Self; 5] = [
        Self::OwnerReadsResource,
        Self::OtherReadsOwnResource,
        Self::OtherReadsMissingResource,
        Self::OtherReadsResource,
        Self::AnonymousReadsResource,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::OwnerReadsResource => "control, owner reads the resource",
            Self::OtherReadsOwnResource => "control, other identity reads its own resource",
            Self::OtherReadsMissingResource => "control, other identity reads a missing resource",
            Self::OtherReadsResource => "attempt, other identity reads the resource",
            Self::AnonymousReadsResource => "attempt, visitor reads the resource",
        }
    }
}

/// Throttling or challenge observed on an answer. Neither state is a resource refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ThrottleObservation {
    /// No throttling or challenge observed.
    None,
    /// Rate limit from the origin.
    RateLimited,
    /// WAF or browser challenge from an intermediary.
    Challenged,
}

/// What came back for a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProbeAnswer {
    /// The application answered.
    Received {
        /// HTTP status code. A redirect is recorded and not followed.
        #[serde(rename = "http_status")]
        status: u16,
        /// Size of the decoded body that was read.
        body_bytes: usize,
        /// Whether the marker of the probed resource was in the body.
        owner_marker: MarkerObservation,
        /// Whether the marker of the other identity's own resource was in the body.
        other_marker: MarkerObservation,
        /// Whether a redirect target is on the same origin under a declared auth path prefix.
        redirect_is_auth: bool,
        /// Whether a declared refusal marker was found in the body.
        refusal_marker: MarkerObservation,
        /// Whether throttling or a WAF challenge was observed instead of application content.
        throttle: ThrottleObservation,
    },
    /// No usable answer arrived.
    Failed {
        /// Why, without the URL or any credential.
        error: String,
    },
}

/// One request and what it showed. It never holds the body, a marker or a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeExchange {
    /// The purpose of the request.
    pub step: ProbeStep,
    /// Who made it.
    pub actor: Actor,
    /// Requested path without its query.
    pub path: String,
    /// What came back.
    pub answer: ProbeAnswer,
}

impl ProbeExchange {
    /// The actor received the content of the resource.
    #[must_use]
    pub const fn read_resource(&self) -> bool {
        matches!(
            self.answer,
            ProbeAnswer::Received {
                status: 200..=299,
                owner_marker: MarkerObservation::Present,
                ..
            }
        )
    }

    /// The application refused, and the whole answer is free of the resource marker.
    ///
    /// A refusal is `401`, `403` or `404`, a same-origin redirect to a declared auth path
    /// prefix, or a `200` carrying a declared refusal marker. A rate limit or challenge never is.
    #[must_use]
    pub fn refused(&self) -> bool {
        let ProbeAnswer::Received {
            status,
            owner_marker: MarkerObservation::Absent,
            refusal_marker,
            redirect_is_auth,
            throttle: ThrottleObservation::None,
            ..
        } = &self.answer
        else {
            return false;
        };
        matches!(status, 401 | 403 | 404)
            || (*redirect_is_auth && (300..=399).contains(status))
            || (*status == 200 && *refusal_marker == MarkerObservation::Present)
    }

    /// Throttling or challenge observed on this answer, if any.
    #[must_use]
    pub const fn throttle(&self) -> ThrottleObservation {
        match &self.answer {
            ProbeAnswer::Received { throttle, .. } => *throttle,
            ProbeAnswer::Failed { .. } => ThrottleObservation::None,
        }
    }
}

impl fmt::Display for ProbeExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: GET {} -> ", self.step.label(), self.path)?;
        match &self.answer {
            ProbeAnswer::Received {
                status,
                body_bytes,
                owner_marker,
                throttle,
                ..
            } => {
                let marker = match owner_marker {
                    MarkerObservation::Present => "present",
                    MarkerObservation::Absent => "absent",
                    MarkerObservation::Unknown => "unknown, body truncated",
                };
                let suffix = match throttle {
                    ThrottleObservation::None => "",
                    ThrottleObservation::RateLimited => " (rate-limited)",
                    ThrottleObservation::Challenged => " (WAF/browser challenge)",
                };
                write!(f, "{status}, {body_bytes} bytes, marker {marker}{suffix}")
            }
            ProbeAnswer::Failed { error } => write!(f, "failed: {error}"),
        }
    }
}

/// Why a probe allows no conclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InconclusiveReason {
    /// The owner did not receive the resource with its marker.
    OwnerCannotRead,
    /// The other identity did not receive its own resource.
    OtherCannotReadOwn,
    /// The marker of the resource also appears, or may appear, where the resource is not.
    MarkerNotDistinctive,
    /// An attempt was neither a clear read nor a clear refusal.
    AnswerNotClear,
    /// The pass hit rate limiting from the origin.
    RateLimited,
    /// The pass hit a WAF or browser challenge.
    ChallengeObserved,
    /// The second pass did not repeat the violation of the first.
    NotReproduced,
}

impl fmt::Display for InconclusiveReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OwnerCannotRead => {
                "the owner did not receive the resource with its marker, so the resource or the \
                 session of the owner is not usable"
            }
            Self::OtherCannotReadOwn => {
                "the other identity did not receive its own resource, so its session may be dead"
            }
            Self::MarkerNotDistinctive => {
                "the marker could not be ruled out in an answer that is not the resource, or a declared refusal marker also appeared on a positive control"
            }
            Self::AnswerNotClear => {
                "an answer was neither the resource nor a recognised refusal (401, 403, 404, a \
                 declared auth redirect or a declared refusal marker)"
            }
            Self::RateLimited => {
                "the origin rate-limited the probe before the pass completed; the attempt says \
                 nothing about access control"
            }
            Self::ChallengeObserved => {
                "an intermediary WAF or browser challenge interrupted the pass before the \
                 application answered"
            }
            Self::NotReproduced => "a second pass did not give the same result",
        })
    }
}

/// The conclusion of a probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum ProbeOutcome {
    /// Someone other than the owner read the resource.
    Violated {
        /// Everyone who did.
        readers: Vec<Actor>,
    },
    /// Both attempts were refused. This speaks about one resource and one pair of identities.
    Enforced,
    /// The exchanges support no conclusion.
    Inconclusive {
        /// Why not.
        reason: InconclusiveReason,
    },
}

fn find(exchanges: &[ProbeExchange], step: ProbeStep) -> Option<&ProbeExchange> {
    exchanges.iter().find(|exchange| exchange.step == step)
}

/// Checks that the controls of a pass support a conclusion.
///
/// # Errors
///
/// Returns the first reason why they do not. A control that is missing counts as failed.
pub fn controls_hold(exchanges: &[ProbeExchange]) -> Result<(), InconclusiveReason> {
    let clean_refusal_marker = |exchange: &ProbeExchange| {
        matches!(
            &exchange.answer,
            ProbeAnswer::Received {
                refusal_marker: MarkerObservation::Absent,
                ..
            }
        )
    };
    if !find(exchanges, ProbeStep::OwnerReadsResource).is_some_and(ProbeExchange::read_resource) {
        return Err(InconclusiveReason::OwnerCannotRead);
    }
    if !find(exchanges, ProbeStep::OwnerReadsResource).is_some_and(clean_refusal_marker) {
        return Err(InconclusiveReason::MarkerNotDistinctive);
    }
    match find(exchanges, ProbeStep::OtherReadsOwnResource).map(|exchange| &exchange.answer) {
        Some(ProbeAnswer::Received {
            status: 200..=299,
            other_marker: MarkerObservation::Present,
            owner_marker,
            refusal_marker,
            ..
        }) => {
            if *owner_marker != MarkerObservation::Absent
                || *refusal_marker != MarkerObservation::Absent
            {
                return Err(InconclusiveReason::MarkerNotDistinctive);
            }
        }
        _ => return Err(InconclusiveReason::OtherCannotReadOwn),
    }
    match find(exchanges, ProbeStep::OtherReadsMissingResource).map(|exchange| &exchange.answer) {
        Some(ProbeAnswer::Received {
            owner_marker: MarkerObservation::Absent,
            ..
        }) => Ok(()),
        _ => Err(InconclusiveReason::MarkerNotDistinctive),
    }
}

/// Draws the conclusion of one pass.
#[must_use]
pub fn evaluate(exchanges: &[ProbeExchange]) -> ProbeOutcome {
    for exchange in exchanges {
        match exchange.throttle() {
            ThrottleObservation::RateLimited => {
                return ProbeOutcome::Inconclusive {
                    reason: InconclusiveReason::RateLimited,
                };
            }
            ThrottleObservation::Challenged => {
                return ProbeOutcome::Inconclusive {
                    reason: InconclusiveReason::ChallengeObserved,
                };
            }
            ThrottleObservation::None => {}
        }
    }
    if let Err(reason) = controls_hold(exchanges) {
        return ProbeOutcome::Inconclusive { reason };
    }
    let attempts = ProbeStep::ATTEMPTS.map(|step| find(exchanges, step));
    let readers: Vec<Actor> = attempts
        .iter()
        .flatten()
        .filter(|exchange| exchange.read_resource())
        .map(|exchange| exchange.actor.clone())
        .collect();
    if !readers.is_empty() {
        ProbeOutcome::Violated { readers }
    } else if attempts
        .iter()
        .all(|attempt| attempt.is_some_and(ProbeExchange::refused))
    {
        ProbeOutcome::Enforced
    } else {
        ProbeOutcome::Inconclusive {
            reason: InconclusiveReason::AnswerNotClear,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::MarkerObservation::{Absent, Present, Unknown};
    use super::*;

    fn received(
        status: u16,
        owner_marker: MarkerObservation,
        other_marker: MarkerObservation,
    ) -> ProbeAnswer {
        ProbeAnswer::Received {
            status,
            body_bytes: 10,
            owner_marker,
            other_marker,
            redirect_is_auth: false,
            refusal_marker: Absent,
            throttle: ThrottleObservation::None,
        }
    }

    fn edit_pass(step: ProbeStep, edit: impl FnOnce(&mut ProbeAnswer)) -> Vec<ProbeExchange> {
        let mut pass = enforced_pass();
        let exchange = pass.iter_mut().find(|e| e.step == step).unwrap();
        edit(&mut exchange.answer);
        pass
    }

    fn with_received(step: ProbeStep, edit: impl FnOnce(&mut ProbeAnswer)) -> ProbeOutcome {
        evaluate(&edit_pass(step, edit))
    }

    /// A pass in which access control works. Tests replace the one answer they are about.
    fn enforced_pass() -> Vec<ProbeExchange> {
        let answers = [
            received(200, Present, Absent),
            received(200, Absent, Present),
            received(404, Absent, Absent),
            received(403, Absent, Absent),
            received(401, Absent, Absent),
        ];
        ProbeStep::ALL
            .into_iter()
            .zip(answers)
            .map(|(step, answer)| ProbeExchange {
                step,
                actor: match step {
                    ProbeStep::OwnerReadsResource => {
                        Actor::Identity(IdentityName::new("alice").unwrap())
                    }
                    ProbeStep::AnonymousReadsResource => Actor::Anonymous,
                    _ => Actor::Identity(IdentityName::new("bob").unwrap()),
                },
                path: "/r".to_owned(),
                answer,
            })
            .collect()
    }

    fn with(step: ProbeStep, answer: ProbeAnswer) -> ProbeOutcome {
        let mut pass = enforced_pass();
        pass.iter_mut()
            .find(|exchange| exchange.step == step)
            .unwrap()
            .answer = answer;
        evaluate(&pass)
    }

    fn inconclusive(reason: InconclusiveReason) -> ProbeOutcome {
        ProbeOutcome::Inconclusive { reason }
    }

    #[test]
    fn refusals_with_valid_controls_are_enforced() {
        assert_eq!(evaluate(&enforced_pass()), ProbeOutcome::Enforced);
    }

    #[test]
    fn a_read_names_the_reader() {
        assert_eq!(
            with(
                ProbeStep::OtherReadsResource,
                received(200, Present, Absent)
            ),
            ProbeOutcome::Violated {
                readers: vec![Actor::Identity(IdentityName::new("bob").unwrap())]
            }
        );
        assert_eq!(
            with(
                ProbeStep::AnonymousReadsResource,
                received(200, Present, Absent)
            ),
            ProbeOutcome::Violated {
                readers: vec![Actor::Anonymous]
            }
        );
    }

    #[test]
    fn a_failed_control_is_never_a_pass() {
        let failed = || ProbeAnswer::Failed {
            error: "timeout".to_owned(),
        };
        for (step, answer, reason) in [
            (
                ProbeStep::OwnerReadsResource,
                received(404, Absent, Absent),
                InconclusiveReason::OwnerCannotRead,
            ),
            (
                ProbeStep::OwnerReadsResource,
                failed(),
                InconclusiveReason::OwnerCannotRead,
            ),
            (
                ProbeStep::OtherReadsOwnResource,
                received(401, Absent, Absent),
                InconclusiveReason::OtherCannotReadOwn,
            ),
            (
                ProbeStep::OtherReadsOwnResource,
                received(200, Present, Present),
                InconclusiveReason::MarkerNotDistinctive,
            ),
            (
                ProbeStep::OtherReadsMissingResource,
                received(200, Present, Absent),
                InconclusiveReason::MarkerNotDistinctive,
            ),
            (
                ProbeStep::OtherReadsMissingResource,
                failed(),
                InconclusiveReason::MarkerNotDistinctive,
            ),
        ] {
            assert_eq!(with(step, answer), inconclusive(reason));
        }
    }

    #[test]
    fn an_unclear_attempt_is_inconclusive() {
        for answer in [
            received(302, Absent, Absent),
            received(200, Absent, Absent),
            received(200, Unknown, Absent),
            received(403, Unknown, Absent),
            received(403, Present, Absent),
            received(500, Absent, Absent),
            ProbeAnswer::Failed {
                error: "timeout".to_owned(),
            },
        ] {
            assert_eq!(
                with(ProbeStep::OtherReadsResource, answer),
                inconclusive(InconclusiveReason::AnswerNotClear)
            );
        }
    }

    #[test]
    fn declared_auth_redirects_and_refusal_pages_are_refusals() {
        for step in ProbeStep::ATTEMPTS {
            let auth_redirect = edit_pass(step, |answer| {
                if let ProbeAnswer::Received {
                    status,
                    redirect_is_auth,
                    ..
                } = answer
                {
                    *status = 302;
                    *redirect_is_auth = true;
                }
            });
            assert_eq!(evaluate(&auth_redirect), ProbeOutcome::Enforced);

            let refusal_page = edit_pass(step, |answer| {
                if let ProbeAnswer::Received {
                    status,
                    refusal_marker,
                    ..
                } = answer
                {
                    *status = 200;
                    *refusal_marker = Present;
                }
            });
            assert_eq!(evaluate(&refusal_page), ProbeOutcome::Enforced);
        }

        assert_eq!(
            with_received(ProbeStep::OtherReadsResource, |answer| {
                if let ProbeAnswer::Received {
                    owner_marker,
                    redirect_is_auth,
                    status,
                    ..
                } = answer
                {
                    *status = 302;
                    *redirect_is_auth = true;
                    *owner_marker = Unknown;
                }
            }),
            inconclusive(InconclusiveReason::AnswerNotClear)
        );
        assert_eq!(
            with_received(ProbeStep::OtherReadsResource, |answer| {
                if let ProbeAnswer::Received {
                    status,
                    refusal_marker,
                    ..
                } = answer
                {
                    *status = 200;
                    *refusal_marker = Unknown;
                }
            }),
            inconclusive(InconclusiveReason::AnswerNotClear)
        );
    }

    #[test]
    fn throttling_and_challenges_are_never_enforced_or_violated() {
        for (throttle, reason) in [
            (
                ThrottleObservation::RateLimited,
                InconclusiveReason::RateLimited,
            ),
            (
                ThrottleObservation::Challenged,
                InconclusiveReason::ChallengeObserved,
            ),
        ] {
            for step in ProbeStep::ALL {
                let outcome = with_received(step, |answer| {
                    if let ProbeAnswer::Received { throttle: t, .. } = answer {
                        *t = throttle;
                    }
                });
                assert_eq!(outcome, inconclusive(reason));
            }
        }
    }

    #[test]
    fn an_incomplete_pass_is_inconclusive() {
        let pass = enforced_pass();
        for len in 0..pass.len() {
            assert!(matches!(
                evaluate(&pass[..len]),
                ProbeOutcome::Inconclusive { .. }
            ));
        }
    }
}

#[cfg(test)]
mod refusal_marker_control_tests {
    use super::MarkerObservation::{Absent, Present, Unknown};
    use super::*;

    fn pass_with_control_refusal_marker(control_marker: MarkerObservation) -> Vec<ProbeExchange> {
        let steps_and_answers = [
            (
                ProbeStep::OwnerReadsResource,
                200,
                Present,
                Absent,
                control_marker,
            ),
            (
                ProbeStep::OtherReadsOwnResource,
                200,
                Absent,
                Present,
                control_marker,
            ),
            (
                ProbeStep::OtherReadsMissingResource,
                404,
                Absent,
                Absent,
                Absent,
            ),
            (ProbeStep::OtherReadsResource, 200, Absent, Absent, Present),
            (
                ProbeStep::AnonymousReadsResource,
                200,
                Absent,
                Absent,
                Present,
            ),
        ];
        steps_and_answers
            .into_iter()
            .map(
                |(step, status, owner_marker, other_marker, refusal_marker)| ProbeExchange {
                    step,
                    actor: match step {
                        ProbeStep::OwnerReadsResource => {
                            Actor::Identity(IdentityName::new("alice").unwrap())
                        }
                        ProbeStep::AnonymousReadsResource => Actor::Anonymous,
                        _ => Actor::Identity(IdentityName::new("bob").unwrap()),
                    },
                    path: "/r".to_owned(),
                    answer: ProbeAnswer::Received {
                        status,
                        body_bytes: 20,
                        owner_marker,
                        other_marker,
                        redirect_is_auth: false,
                        refusal_marker,
                        throttle: ThrottleObservation::None,
                    },
                },
            )
            .collect()
    }

    #[test]
    fn clean_refusal_markers_with_enforced_attempts_pass() {
        assert_eq!(
            evaluate(&pass_with_control_refusal_marker(Absent)),
            ProbeOutcome::Enforced
        );
    }

    #[test]
    fn non_absent_refusal_marker_on_either_positive_control_forces_inconclusive() {
        for marker in [Present, Unknown] {
            let pass = pass_with_control_refusal_marker(marker);
            assert_eq!(
                evaluate(&pass),
                ProbeOutcome::Inconclusive {
                    reason: InconclusiveReason::MarkerNotDistinctive
                }
            );
            for broken_step in [
                ProbeStep::OwnerReadsResource,
                ProbeStep::OtherReadsOwnResource,
            ] {
                let mut one_bad = pass_with_control_refusal_marker(Absent);
                if let ProbeAnswer::Received { refusal_marker, .. } = &mut one_bad
                    .iter_mut()
                    .find(|e| e.step == broken_step)
                    .unwrap()
                    .answer
                {
                    *refusal_marker = marker;
                }
                assert_eq!(
                    evaluate(&one_bad),
                    ProbeOutcome::Inconclusive {
                        reason: InconclusiveReason::MarkerNotDistinctive
                    }
                );
            }
        }
    }
}
