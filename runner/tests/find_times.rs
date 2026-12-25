// SPDX-License-Identifier: GPL-3.0-or-later
//! A listing has the files' own times (#129), as 64-bit and 32-bit programs see them.
//! Linux sets the times here, because a program cannot yet (#11).

mod common;

use std::fs::{File, FileTimes};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

#[test]
fn a_listing_has_each_files_times() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("find_times");
    std::fs::create_dir_all(&dir).unwrap();
    // Seconds since 1970, and the same in 100 ns since 1601.
    for (name, seconds) in [("a.dat", 1_000_000_000), ("b.dat", 1_500_000_000)] {
        let modified = UNIX_EPOCH + Duration::from_secs(seconds);
        let times = FileTimes::new().set_modified(modified).set_accessed(modified + Duration::from_secs(1));
        File::create(dir.join(name)).unwrap().set_times(times).unwrap();
    }
    for (bits, kind) in [(64, common::X64), (32, common::X86)] {
        let (stdout, _) = common::run(common::program("find_times", &kind)().current_dir(&dir));
        assert_eq!(
            stdout,
            "a 126444736000000000 126444736010000000, created 1, same 1 1 1\n\
             b 131444736000000000 131444736010000000, created 1, same 1 1 1\n",
            "{bits}-bit"
        );
    }
}
