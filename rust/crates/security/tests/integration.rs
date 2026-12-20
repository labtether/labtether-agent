//! Integration tests for `labtether-agent-security` in one test binary so
//! `cases` links once.

#![cfg(target_os = "linux")]

mod cases;
mod go_lists;
mod output_cases;
mod run_process;
mod shared_cases;
