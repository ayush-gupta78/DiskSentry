mod classification;
mod recommendations;
mod scoring;
mod types;

pub use classification::{CacheLocations, classify_file, protected};
pub use recommendations::{SuggestOptions, suggest, suggest_from};
pub use types::{
    AdvisorReport, CandidateCategory, CleanupCandidate, CleanupRisk, Confidence, DeletedFinding,
    GrowthEvidence,
};
