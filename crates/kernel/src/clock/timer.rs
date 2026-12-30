//! Kernel timer callback namespace IDs, implemented in pure-safe `elysia-itimer`.

#[cfg(test)]
use itimer::{TimerNamespace, make_timer_id, parse_timer_id};

#[cfg(test)]
mod tests {
    use super::*;
    use elysia_macros::ktest;

    #[ktest]
    fn test_timer_id_encoding() {
        let timer_id = make_timer_id(TimerNamespace::ITimer, 42);
        assert_eq!(parse_timer_id(timer_id), (TimerNamespace::ITimer, 42));
    }
}
