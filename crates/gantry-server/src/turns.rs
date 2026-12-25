//! Work that goes on in the background, once at a time for each thing, until somebody stops it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The work that goes on at the moment, by ID, and how to stop each.
#[derive(Clone, Default)]
pub struct Turns(Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>);

impl Turns {
    fn all(&self) -> MutexGuard<'_, HashMap<String, Arc<AtomicBool>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn has(&self, id: &str) -> bool {
        self.all().contains_key(id)
    }

    /// Ask for the work to stop once what is in hand is done. `false` if there is none.
    pub(crate) fn stop(&self, id: &str) -> bool {
        let all = self.all();
        all.get(id).is_some_and(|stop| {
            stop.store(true, Ordering::Relaxed);
            true
        })
    }
}

/// The right to do some work, until this is dropped.
pub(crate) struct Turn {
    turns: Turns,
    id: String,
    stop: Arc<AtomicBool>,
}

impl Turn {
    /// `None` if somebody has the turn already.
    pub(crate) fn take(turns: &Turns, id: &str) -> Option<Self> {
        Self::take_unless(turns, id, |all| all.contains_key(id))
    }

    /// `None` if any other work goes on.
    pub(crate) fn take_alone(turns: &Turns, id: &str) -> Option<Self> {
        Self::take_unless(turns, id, |all| !all.is_empty())
    }

    fn take_unless(
        turns: &Turns,
        id: &str,
        is_taken: impl FnOnce(&HashMap<String, Arc<AtomicBool>>) -> bool,
    ) -> Option<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut all = turns.all();
        if is_taken(&all) {
            return None;
        }
        all.insert(id.to_string(), Arc::clone(&stop));
        Some(Self {
            turns: turns.clone(),
            id: id.to_string(),
            stop,
        })
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.turns.all().remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_turn_is_over_when_it_is_dropped() {
        let turns = Turns::default();
        let first = Turn::take(&turns, "a").unwrap();
        assert!(Turn::take(&turns, "a").is_none());
        assert!(Turn::take_alone(&turns, "b").is_none());
        assert!(Turn::take(&turns, "b").is_some());
        assert!(turns.stop("a") && !turns.stop("b") && first.is_stopped());
        drop(first);
        assert!(!turns.has("a"));
        assert!(!Turn::take_alone(&turns, "a").unwrap().is_stopped());
    }
}
