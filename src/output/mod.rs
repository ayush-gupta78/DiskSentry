pub mod json;
pub mod text;
pub mod watch;

use disk_space_detective::scanner::EntrySize;

pub fn ranking(entries: &mut Vec<EntrySize>, apparent: bool, min_size: u64, top: usize) {
    entries.retain(|entry| entry.selected_bytes(apparent) >= min_size);
    entries.sort_unstable_by(|a, b| {
        b.selected_bytes(apparent)
            .cmp(&a.selected_bytes(apparent))
            .then_with(|| a.path.cmp(&b.path))
    });
    entries.truncate(top);
}
