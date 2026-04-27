// ANSI color helpers — no external dependency
#![allow(dead_code)]

pub const RESET: &str = "\x1b[0m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[2m";

pub const RED: &str = "\x1b[31m";
pub const GREEN: &str = "\x1b[32m";
pub const YELLOW: &str = "\x1b[33m";
pub const BLUE: &str = "\x1b[34m";
pub const MAGENTA: &str = "\x1b[35m";
pub const CYAN: &str = "\x1b[36m";
pub const WHITE: &str = "\x1b[37m";

pub const BRED: &str = "\x1b[91m";
pub const BGREEN: &str = "\x1b[92m";
pub const BYELLOW: &str = "\x1b[93m";
pub const BBLUE: &str = "\x1b[94m";
pub const BMAGENTA: &str = "\x1b[95m";
pub const BCYAN: &str = "\x1b[96m";
pub const BWHITE: &str = "\x1b[97m";
