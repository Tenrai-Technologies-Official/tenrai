use super::*;

#[tokio::test]
async fn the_newest_candidate_goes_first_and_the_oldest_gives_way() {
    let waiting = Waiting::new(2);
    assert_eq!(waiting.push(1), None);
    assert_eq!(waiting.push(2), None);
    assert_eq!(waiting.push(3), Some(1));
    assert_eq!(waiting.pop().await, 3);
    assert_eq!(waiting.pop().await, 2);
}

#[test]
fn a_pending_or_completed_candidate_is_not_queued_twice() {
    let mut state = CandidateState::default();
    let id = Hash384([7; 48]);
    assert!(state.reserve(id));
    assert!(!state.reserve(id));
    state.finish(id);
    assert!(!state.reserve(id));
}

#[test]
fn a_completed_candidate_remains_deduplicated() {
    let mut state = CandidateState::default();
    let id = Hash384([7; 48]);
    assert!(state.reserve(id));
    state.finish(id);
    assert!(!state.reserve(id));
}

#[test]
fn transient_failures_retry_through_the_inclusive_registration_window() {
    let mut retry = CandidateRetry::new(12);
    assert!(retry.registration_window_open(12));
    match retry.after_failure(12) {
        RetryDecision::Retry { attempt, delay } => {
            assert_eq!(attempt, 1);
            assert_eq!(delay, Duration::from_millis(CANDIDATE_RETRY_INITIAL_MILLIS));
        }
        RetryDecision::Expired => panic!("the inclusive window end must remain live"),
    }
    match retry.after_failure(12) {
        RetryDecision::Retry { attempt, delay } => {
            assert_eq!(attempt, 2);
            assert_eq!(delay, Duration::from_millis(200));
        }
        RetryDecision::Expired => panic!("the inclusive window end must remain live"),
    }
    assert!(matches!(retry.after_failure(13), RetryDecision::Expired));
    assert!(!retry.registration_window_open(13));
}

#[test]
fn retries_have_a_bounded_backoff() {
    assert_eq!(candidate_retry_delay(1), Duration::from_millis(100));
    assert_eq!(candidate_retry_delay(2), Duration::from_millis(200));
    assert_eq!(candidate_retry_delay(5), CANDIDATE_RETRY_MAX_DELAY);
    assert_eq!(candidate_retry_delay(u32::MAX), CANDIDATE_RETRY_MAX_DELAY);
}

#[test]
fn only_node_classified_submissions_are_terminal() {
    assert!(matches!(
        submission_decision(Ok(Submission::Accepted)),
        SubmissionDecision::Terminal(Submission::Accepted)
    ));
    assert!(matches!(
        submission_decision(Ok(Submission::Known)),
        SubmissionDecision::Terminal(Submission::Known)
    ));
    assert!(matches!(
        submission_decision(Ok(Submission::Stale(String::new()))),
        SubmissionDecision::Terminal(Submission::Stale(_))
    ));
    assert!(matches!(
        submission_decision(Ok(Submission::Rejected(String::new()))),
        SubmissionDecision::Terminal(Submission::Rejected(_))
    ));
    assert!(matches!(
        submission_decision(Err(tenrai_mining::node::NodeError::Busy)),
        SubmissionDecision::Retry(tenrai_mining::node::NodeError::Busy)
    ));
    assert!(matches!(
        submission_decision(Err(tenrai_mining::node::NodeError::BlockId)),
        SubmissionDecision::Retry(tenrai_mining::node::NodeError::BlockId)
    ));
}
