//! A fixed-size worker pool over a slice.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

/// Runs `work` on every item with up to `jobs` threads and hands each success
/// to `consume` on the calling thread, in completion order.
///
/// Items are started in order. After the first failure no new item starts, and
/// the error returned is the one for the earliest failing item, which is the
/// error `ProcessPoolExecutor.map` would raise.
pub fn run<T, R, E>(
    items: &[T],
    jobs: usize,
    work: impl Fn(&T) -> Result<R, E> + Sync,
    mut consume: impl FnMut(R),
) -> Result<(), E>
where
    T: Sync,
    R: Send,
    E: Send,
{
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let mut first_error: Option<(usize, E)> = None;
    let workers = jobs.clamp(1, items.len().max(1));
    thread::scope(|scope| {
        let (tx, rx) = mpsc::sync_channel::<(usize, Result<R, E>)>(workers);
        for _ in 0..workers {
            let tx = tx.clone();
            let (next, stop, work) = (&next, &stop, &work);
            scope.spawn(move || loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= items.len() {
                    break;
                }
                let result = work(&items[i]);
                if result.is_err() {
                    stop.store(true, Ordering::Relaxed);
                }
                if tx.send((i, result)).is_err() {
                    break;
                }
            });
        }
        drop(tx);
        for (i, result) in rx {
            match result {
                Ok(value) if first_error.is_none() => consume(value),
                Ok(_) => {}
                Err(error) => {
                    if first_error.as_ref().is_none_or(|(j, _)| i < *j) {
                        first_error = Some((i, error));
                    }
                }
            }
        }
    });
    match first_error {
        Some((_, error)) => Err(error),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reports_earliest_failure() {
        let items: Vec<usize> = (0..50).collect();
        let result = super::run(&items, 8, |&i| if i == 7 || i == 3 { Err(i) } else { Ok(i) }, |_| {});
        assert_eq!(result, Err(3));
    }

    #[test]
    fn consumes_every_success() {
        let items: Vec<u64> = (1..=100).collect();
        let mut total = 0;
        super::run(&items, 4, |&i| Ok::<_, ()>(i), |v| total += v).unwrap();
        assert_eq!(total, 5050);
    }
}
