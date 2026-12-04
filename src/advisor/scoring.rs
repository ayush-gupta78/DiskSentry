use super::types::{CandidateCategory, CleanupCandidate, CleanupRisk};

/// 0–100 investigation priority, never an estimate of safe reclaimable space.
/// Risk caps are deliberately independent of evidence confidence.
pub(crate) fn score(candidate: &mut CleanupCandidate) {
    let base: u8 = match candidate.category {
        CandidateCategory::Cache => 55,
        CandidateCategory::TemporaryFile => 36,
        CandidateCategory::Archive => 34,
        CandidateCategory::Backup => 22,
        CandidateCategory::Log => 27,
        CandidateCategory::LargeFile => 24,
        CandidateCategory::LargeDirectory => 20,
    };
    let size: u8 = match candidate.allocated_bytes {
        1_073_741_824.. => 18,
        104_857_600.. => 13,
        16_777_216.. => 8,
        1_048_576.. => 3,
        _ => 0,
    };
    candidate
        .score_factors
        .push(format!("Category priority: +{base}"));
    candidate
        .score_factors
        .push(format!("Observed allocated size tier: +{size}"));
    let mut total = base.saturating_add(size);
    if candidate.growth.as_ref().is_some_and(|e| {
        e.current_matches_snapshot
            && e.snapshots_complete
            && e.allocated_growth_bytes.is_some_and(|n| n > 0)
            && e.growth_rate_bytes_per_hour.is_some()
    }) {
        total = total.saturating_add(8);
        candidate
            .score_factors
            .push("Verified historical growth: +8".into());
    } else {
        candidate
            .score_factors
            .push("No verified current historical-growth bonus: +0".into());
    }
    let cap = match candidate.risk {
        CleanupRisk::High => 25,
        CleanupRisk::Unknown => 65,
        CleanupRisk::Medium => 85,
        CleanupRisk::Low => 90,
    };
    candidate.score = total.min(cap);
    candidate.score_factors.push(format!(
        "Risk {:?} caps investigation priority at {cap}/100; final {}/100",
        candidate.risk, candidate.score
    ));
}
