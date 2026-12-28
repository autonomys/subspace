//! Farmer-specific piece getter

use crate::farm::plotted_pieces::PlottedPieces;
use crate::farmer_cache::FarmerCaches;
use crate::node_client::NodeClient;
use async_lock::RwLock as AsyncRwLock;
use async_trait::async_trait;
use backon::{ExponentialBuilder, Retryable};
use futures::channel::mpsc;
use futures::future::FusedFuture;
use futures::stream::FuturesUnordered;
use futures::{FutureExt, Stream, StreamExt, stream};
use std::fmt;
use std::hash::Hash;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;
use subspace_core_primitives::pieces::{Piece, PieceIndex};
use subspace_data_retrieval::piece_getter::PieceGetter;
use subspace_networking::utils::multihash::ToMultihash;
use subspace_networking::utils::piece_provider::{PieceProvider, PieceValidator};
use tracing::{debug, error, info, trace};

pub mod piece_validator;

const MAX_RANDOM_WALK_ROUNDS: usize = 15;

/// Interval for logging where pieces requested through piece getters come from
pub const PIECE_SOURCES_LOG_INTERVAL: Duration = Duration::from_mins(1);

/// Retry policy for getting pieces from DSN cache
#[derive(Debug)]
pub struct DsnCacheRetryPolicy {
    /// Max number of retries when trying to get piece from DSN cache
    pub max_retries: u16,
    /// Exponential backoff between retries
    pub backoff: ExponentialBuilder,
}

/// Number of pieces per source used by [`FarmerPieceGetter`]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct PieceSourceCounts {
    /// Farmer caches
    pub farmer_caches: usize,
    /// Piece caches of other peers on DSN (L2)
    pub dsn_cache: usize,
    /// Node RPC
    pub node: usize,
    /// Local plots
    pub plots: usize,
    /// Plots of other peers on DSN (L1)
    pub dsn_archive: usize,
}

/// Snapshot of where pieces requested through [`FarmerPieceGetter`] come from
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct FarmerPieceGetterStats {
    /// Pieces currently waiting for each source
    pub waiting: PieceSourceCounts,
    /// Pieces obtained from each source since start
    pub obtained: PieceSourceCounts,
    /// Pieces that were not found in any source since start
    pub not_found: usize,
}

#[derive(Debug, Default)]
struct SourceCounters {
    waiting: AtomicUsize,
    obtained: AtomicUsize,
}

impl SourceCounters {
    fn start_waiting(&self, count: usize) -> WaitingGuard<'_> {
        self.waiting.fetch_add(count, Ordering::Relaxed);
        WaitingGuard {
            waiting: &self.waiting,
            remaining: count,
        }
    }

    fn add_obtained(&self) {
        self.obtained.fetch_add(1, Ordering::Relaxed);
    }
}

/// Decrements the waiting counter for pieces that are no longer waiting, including all remaining
/// pieces on drop, so that cancelled requests are not counted as waiting forever
struct WaitingGuard<'a> {
    waiting: &'a AtomicUsize,
    remaining: usize,
}

impl Drop for WaitingGuard<'_> {
    fn drop(&mut self) {
        self.waiting.fetch_sub(self.remaining, Ordering::Relaxed);
    }
}

impl WaitingGuard<'_> {
    fn finish_one(&mut self) {
        if self.remaining > 0 {
            self.remaining -= 1;
            self.waiting.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, Default)]
struct Stats {
    farmer_caches: SourceCounters,
    dsn_cache: SourceCounters,
    node: SourceCounters,
    plots: SourceCounters,
    dsn_archive: SourceCounters,
    not_found: AtomicUsize,
}

impl Stats {
    fn add_not_found(&self) {
        self.not_found.fetch_add(1, Ordering::Relaxed);
    }

    fn load_counts(&self, load: fn(&SourceCounters) -> usize) -> PieceSourceCounts {
        PieceSourceCounts {
            farmer_caches: load(&self.farmer_caches),
            dsn_cache: load(&self.dsn_cache),
            node: load(&self.node),
            plots: load(&self.plots),
            dsn_archive: load(&self.dsn_archive),
        }
    }

    fn snapshot(&self) -> FarmerPieceGetterStats {
        FarmerPieceGetterStats {
            waiting: self.load_counts(|counters| counters.waiting.load(Ordering::Relaxed)),
            obtained: self.load_counts(|counters| counters.obtained.load(Ordering::Relaxed)),
            not_found: self.not_found.load(Ordering::Relaxed),
        }
    }
}

/// Periodically logs where pieces obtained through a piece getter come from, while there is
/// activity. `prefix` is used as the start of each log message so different piece getters can be
/// distinguished during post-processing.
pub async fn log_piece_sources(prefix: &str, stats: impl Fn() -> FarmerPieceGetterStats) {
    let mut previous = stats();

    loop {
        tokio::time::sleep(PIECE_SOURCES_LOG_INTERVAL).await;

        let stats = stats();
        if stats.waiting == PieceSourceCounts::default() && stats == previous {
            continue;
        }

        let obtained = PieceSourceCounts {
            farmer_caches: stats
                .obtained
                .farmer_caches
                .saturating_sub(previous.obtained.farmer_caches),
            dsn_cache: stats
                .obtained
                .dsn_cache
                .saturating_sub(previous.obtained.dsn_cache),
            node: stats.obtained.node.saturating_sub(previous.obtained.node),
            plots: stats.obtained.plots.saturating_sub(previous.obtained.plots),
            dsn_archive: stats
                .obtained
                .dsn_archive
                .saturating_sub(previous.obtained.dsn_archive),
        };
        info!(
            "{}, waiting now: {}",
            prefix,
            format_piece_source_counts(&stats.waiting),
        );
        info!(
            "{}, obtained in last {}s: {}, not found: {}",
            prefix,
            PIECE_SOURCES_LOG_INTERVAL.as_secs(),
            format_piece_source_counts(&obtained),
            stats.not_found.saturating_sub(previous.not_found),
        );

        previous = stats;
    }
}

/// Formats [`PieceSourceCounts`] for log messages
pub fn format_piece_source_counts(counts: &PieceSourceCounts) -> String {
    let PieceSourceCounts {
        farmer_caches,
        dsn_cache,
        node,
        plots,
        dsn_archive,
    } = counts;

    format!(
        "farmer caches: {farmer_caches}, DSN cache: {dsn_cache}, node: {node}, plots: {plots}, \
        DSN archive: {dsn_archive}"
    )
}

struct Inner<FarmIndex, PV, NC> {
    piece_provider: PieceProvider<PV>,
    farmer_caches: FarmerCaches,
    node_client: NC,
    plotted_pieces: Arc<AsyncRwLock<PlottedPieces<FarmIndex>>>,
    dsn_cache_retry_policy: DsnCacheRetryPolicy,
    stats: Stats,
}

/// Farmer-specific piece getter.
///
/// Implements [`PieceGetter`] for plotting purposes, but useful outside of that as well.
pub struct FarmerPieceGetter<FarmIndex, PV, NC> {
    inner: Arc<Inner<FarmIndex, PV, NC>>,
}

impl<FarmIndex, PV, NC> fmt::Debug for FarmerPieceGetter<FarmIndex, PV, NC> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FarmerPieceGetter").finish_non_exhaustive()
    }
}

impl<FarmIndex, PV, NC> Clone for FarmerPieceGetter<FarmIndex, PV, NC> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<FarmIndex, PV, NC> FarmerPieceGetter<FarmIndex, PV, NC>
where
    FarmIndex: Hash + Eq + Copy + fmt::Debug + Send + Sync + 'static,
    usize: From<FarmIndex>,
    PV: PieceValidator + Send + 'static,
    NC: NodeClient,
{
    /// Create new instance
    pub fn new(
        piece_provider: PieceProvider<PV>,
        farmer_caches: FarmerCaches,
        node_client: NC,
        plotted_pieces: Arc<AsyncRwLock<PlottedPieces<FarmIndex>>>,
        dsn_cache_retry_policy: DsnCacheRetryPolicy,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                piece_provider,
                farmer_caches,
                node_client,
                plotted_pieces,
                dsn_cache_retry_policy,
                stats: Stats::default(),
            }),
        }
    }

    /// Statistics about where requested pieces come from
    pub fn stats(&self) -> FarmerPieceGetterStats {
        self.inner.stats.snapshot()
    }

    /// Fast way to get piece using various caches
    pub async fn get_piece_fast(&self, piece_index: PieceIndex) -> Option<Piece> {
        self.get_piece_fast_internal(piece_index).await
    }

    async fn get_piece_fast_internal(&self, piece_index: PieceIndex) -> Option<Piece> {
        let inner = &self.inner;
        let stats = &inner.stats;

        trace!(%piece_index, "Getting piece from farmer cache");
        let maybe_piece = {
            let _waiting = stats.farmer_caches.start_waiting(1);
            inner
                .farmer_caches
                .get_piece(piece_index.to_multihash())
                .await
        };
        if let Some(piece) = maybe_piece {
            stats.farmer_caches.add_obtained();
            trace!(%piece_index, "Got piece from farmer cache successfully");
            return Some(piece);
        }

        // L2 piece acquisition
        trace!(%piece_index, "Getting piece from DSN L2 cache");
        let maybe_piece = {
            let _waiting = stats.dsn_cache.start_waiting(1);
            inner.piece_provider.get_piece_from_cache(piece_index).await
        };
        if let Some(piece) = maybe_piece {
            stats.dsn_cache.add_obtained();
            let added_to_cache = inner
                .farmer_caches
                .maybe_store_additional_piece(piece_index, &piece)
                .await;
            trace!(%piece_index, %added_to_cache, "Got piece from DSN L2 cache");
            return Some(piece);
        }

        // Try node's RPC before reaching to L1 (archival storage on DSN)
        trace!(%piece_index, "Getting piece from node");
        let result = {
            let _waiting = stats.node.start_waiting(1);
            inner.node_client.piece(piece_index).await
        };
        match result {
            Ok(Some(piece)) => {
                stats.node.add_obtained();
                let added_to_cache = inner
                    .farmer_caches
                    .maybe_store_additional_piece(piece_index, &piece)
                    .await;
                trace!(%piece_index, %added_to_cache, "Got piece from node successfully");
                return Some(piece);
            }
            Ok(None) => {
                // Nothing to do
            }
            Err(error) => {
                error!(
                    %error,
                    %piece_index,
                    "Failed to retrieve first segment piece from node"
                );
            }
        }

        None
    }

    /// Slow way to get piece using archival storage
    pub async fn get_piece_slow(&self, piece_index: PieceIndex) -> Option<Piece> {
        self.get_piece_slow_internal(piece_index).await
    }

    /// Slow way to get piece using archival storage
    async fn get_piece_slow_internal(&self, piece_index: PieceIndex) -> Option<Piece> {
        let inner = &self.inner;
        let stats = &inner.stats;

        trace!(%piece_index, "Getting piece from local plot");
        let maybe_read_piece_fut = inner
            .plotted_pieces
            .try_read()
            .and_then(|plotted_pieces| plotted_pieces.read_piece(piece_index));

        if let Some(read_piece_fut) = maybe_read_piece_fut {
            let maybe_piece = {
                let _waiting = stats.plots.start_waiting(1);
                read_piece_fut.await
            };

            if let Some(piece) = maybe_piece {
                stats.plots.add_obtained();
                let added_to_cache = inner
                    .farmer_caches
                    .maybe_store_additional_piece(piece_index, &piece)
                    .await;
                trace!(%piece_index, %added_to_cache, "Got piece from local plot successfully");
                return Some(piece);
            }
        }

        // L1 piece acquisition
        trace!(%piece_index, "Getting piece from DSN L1.");

        let archival_storage_search_result = {
            let _waiting = stats.dsn_archive.start_waiting(1);
            inner
                .piece_provider
                .get_piece_from_archival_storage(piece_index, MAX_RANDOM_WALK_ROUNDS)
                .await
        };

        if let Some(piece) = archival_storage_search_result {
            stats.dsn_archive.add_obtained();
            let added_to_cache = inner
                .farmer_caches
                .maybe_store_additional_piece(piece_index, &piece)
                .await;
            trace!(%piece_index, %added_to_cache, "DSN L1 lookup succeeded");
            return Some(piece);
        }

        None
    }

    /// Downgrade to [`WeakFarmerPieceGetter`] in order to break reference cycles with internally
    /// used [`Arc`]
    pub fn downgrade(&self) -> WeakFarmerPieceGetter<FarmIndex, PV, NC> {
        WeakFarmerPieceGetter {
            inner: Arc::downgrade(&self.inner),
        }
    }
}

#[async_trait]
impl<FarmIndex, PV, NC> PieceGetter for FarmerPieceGetter<FarmIndex, PV, NC>
where
    FarmIndex: Hash + Eq + Copy + fmt::Debug + Send + Sync + 'static,
    usize: From<FarmIndex>,
    PV: PieceValidator + Send + 'static,
    NC: NodeClient,
{
    async fn get_piece(&self, piece_index: PieceIndex) -> anyhow::Result<Option<Piece>> {
        {
            let retries = AtomicU32::new(0);
            let max_retries = u32::from(self.inner.dsn_cache_retry_policy.max_retries);
            let maybe_piece_fut = (|| async {
                let current_attempt = retries.fetch_add(1, Ordering::Relaxed);

                if let Some(piece) = self.get_piece_fast_internal(piece_index).await {
                    trace!(%piece_index, current_attempt, "Got piece fast");
                    return Ok(Some(piece));
                }
                if current_attempt >= max_retries {
                    if max_retries > 0 {
                        debug!(
                            %piece_index,
                            current_attempt,
                            max_retries,
                            "Couldn't get a piece fast. No retries left"
                        );
                    }
                    return Ok(None);
                }

                trace!(%piece_index, current_attempt, "Couldn't get a piece fast, retrying...");

                Err("Couldn't get piece fast")
            })
            .retry(self.inner.dsn_cache_retry_policy.backoff);

            if let Ok(Some(piece)) = maybe_piece_fut.await {
                trace!(%piece_index, "Got piece from cache successfully");
                return Ok(Some(piece));
            }
        };

        if let Some(piece) = self.get_piece_slow_internal(piece_index).await {
            return Ok(Some(piece));
        }

        self.inner.stats.add_not_found();
        debug!(
            %piece_index,
            "Cannot acquire piece: all methods yielded empty result"
        );
        Ok(None)
    }

    async fn get_pieces<'a>(
        &'a self,
        piece_indices: Vec<PieceIndex>,
    ) -> anyhow::Result<
        Box<dyn Stream<Item = (PieceIndex, anyhow::Result<Option<Piece>>)> + Send + Unpin + 'a>,
    > {
        let (tx, mut rx) = mpsc::unbounded();

        let fut = async move {
            let tx = &tx;
            let stats = &self.inner.stats;

            let piece_count = piece_indices.len();
            debug!(%piece_count, "Getting pieces from farmer cache");
            let mut pieces_not_found_in_farmer_cache = Vec::new();
            let mut farmer_caches_waiting = stats.farmer_caches.start_waiting(piece_count);
            let mut pieces_in_farmer_cache =
                self.inner.farmer_caches.get_pieces(piece_indices).await;

            while let Some((piece_index, maybe_piece)) = pieces_in_farmer_cache.next().await {
                farmer_caches_waiting.finish_one();
                let Some(piece) = maybe_piece else {
                    pieces_not_found_in_farmer_cache.push(piece_index);
                    continue;
                };
                stats.farmer_caches.add_obtained();
                tx.unbounded_send((piece_index, Ok(Some(piece))))
                    .expect("This future isn't polled after receiver is dropped; qed");
            }
            drop(farmer_caches_waiting);

            if pieces_not_found_in_farmer_cache.is_empty() {
                return;
            }

            debug!(
                remaining_piece_count = %pieces_not_found_in_farmer_cache.len(),
                %piece_count,
                "Getting pieces from DSN cache",
            );
            let mut pieces_not_found_in_dsn_cache = Vec::new();
            let mut dsn_cache_waiting = stats
                .dsn_cache
                .start_waiting(pieces_not_found_in_farmer_cache.len());
            let mut pieces_in_dsn_cache = self
                .inner
                .piece_provider
                .get_from_cache(pieces_not_found_in_farmer_cache)
                .await;

            while let Some((piece_index, maybe_piece)) = pieces_in_dsn_cache.next().await {
                dsn_cache_waiting.finish_one();
                let Some(piece) = maybe_piece else {
                    pieces_not_found_in_dsn_cache.push(piece_index);
                    continue;
                };
                stats.dsn_cache.add_obtained();
                // TODO: Would be nice to have concurrency here
                let added_to_cache = self
                    .inner
                    .farmer_caches
                    .maybe_store_additional_piece(piece_index, &piece)
                    .await;
                trace!(%piece_index, %added_to_cache, "Got piece from DSN cache successfully");
                tx.unbounded_send((piece_index, Ok(Some(piece))))
                    .expect("This future isn't polled after receiver is dropped; qed");
            }
            drop(dsn_cache_waiting);

            if pieces_not_found_in_dsn_cache.is_empty() {
                return;
            }

            debug!(
                remaining_piece_count = %pieces_not_found_in_dsn_cache.len(),
                %piece_count,
                "Getting pieces from node",
            );
            let pieces_not_found_on_node = pieces_not_found_in_dsn_cache
                .into_iter()
                .map(|piece_index| async move {
                    let result = {
                        let _waiting = stats.node.start_waiting(1);
                        self.inner.node_client.piece(piece_index).await
                    };
                    match result {
                        Ok(Some(piece)) => {
                            stats.node.add_obtained();
                            let added_to_cache = self.inner
                                .farmer_caches
                                .maybe_store_additional_piece(piece_index, &piece)
                                .await;
                            trace!(%piece_index, %added_to_cache, "Got piece from node successfully");

                            tx.unbounded_send((piece_index, Ok(Some(piece))))
                                .expect("This future isn't polled after receiver is dropped; qed");
                            None
                        }
                        Ok(None) => Some(piece_index),
                        Err(error) => {
                            error!(
                                %error,
                                %piece_index,
                                "Failed to retrieve first segment piece from node"
                            );
                            Some(piece_index)
                        }
                    }
                })
                .collect::<FuturesUnordered<_>>()
                .filter_map(|maybe_piece_index| async move { maybe_piece_index })
                .collect::<Vec<_>>()
                .await;

            if pieces_not_found_on_node.is_empty() {
                return;
            }

            debug!(
                remaining_piece_count = %pieces_not_found_on_node.len(),
                %piece_count,
                "Some pieces were not easily reachable",
            );
            pieces_not_found_on_node
                .into_iter()
                .map(|piece_index| async move {
                    let maybe_piece = self.get_piece_slow_internal(piece_index).await;
                    if maybe_piece.is_none() {
                        stats.add_not_found();
                    }

                    tx.unbounded_send((piece_index, Ok(maybe_piece)))
                        .expect("This future isn't polled after receiver is dropped; qed");
                })
                .collect::<FuturesUnordered<_>>()
                // Simply drain everything
                .for_each(|()| async {})
                .await;
        };
        let mut fut = Box::pin(fut.fuse());

        // Drive above future and stream back any pieces that were downloaded so far
        Ok(Box::new(stream::poll_fn(move |cx| {
            if !fut.is_terminated() {
                // Result doesn't matter, we'll need to poll stream below anyway
                let _ = fut.poll_unpin(cx);
            }

            if let Poll::Ready(maybe_result) = rx.poll_next_unpin(cx) {
                return Poll::Ready(maybe_result);
            }

            // Exit will be done by the stream above
            Poll::Pending
        })))
    }
}

/// Weak farmer piece getter, can be upgraded to [`FarmerPieceGetter`]
pub struct WeakFarmerPieceGetter<FarmIndex, PV, NC> {
    inner: Weak<Inner<FarmIndex, PV, NC>>,
}

impl<FarmIndex, PV, NC> fmt::Debug for WeakFarmerPieceGetter<FarmIndex, PV, NC> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WeakFarmerPieceGetter")
            .finish_non_exhaustive()
    }
}

impl<FarmIndex, PV, NC> Clone for WeakFarmerPieceGetter<FarmIndex, PV, NC> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

/// This wrapper allows us to return the stream, which in turn depends on `piece_getter` that was
/// previously on the stack of the inner function. What this wrapper does is create a
/// self-referential data structure, so we can move both together, while still implementing `Stream`
/// trait as necessary.
#[ouroboros::self_referencing]
struct StreamWithPieceGetter<FarmIndex, PV, NC>
where
    FarmIndex: 'static,
    PV: 'static,
    NC: 'static,
{
    piece_getter: FarmerPieceGetter<FarmIndex, PV, NC>,
    #[borrows(piece_getter)]
    #[covariant]
    stream:
        Box<dyn Stream<Item = (PieceIndex, anyhow::Result<Option<Piece>>)> + Send + Unpin + 'this>,
}

impl<FarmIndex, PV, NC> Stream for StreamWithPieceGetter<FarmIndex, PV, NC>
where
    FarmIndex: 'static,
    PV: 'static,
    NC: 'static,
{
    type Item = (PieceIndex, anyhow::Result<Option<Piece>>);

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut()
            .with_stream_mut(|stream| stream.poll_next_unpin(cx))
    }
}

#[async_trait]
impl<FarmIndex, PV, NC> PieceGetter for WeakFarmerPieceGetter<FarmIndex, PV, NC>
where
    FarmIndex: Hash + Eq + Copy + fmt::Debug + Send + Sync + 'static,
    usize: From<FarmIndex>,
    PV: PieceValidator + Send + 'static,
    NC: NodeClient,
{
    async fn get_piece(&self, piece_index: PieceIndex) -> anyhow::Result<Option<Piece>> {
        let Some(piece_getter) = self.upgrade() else {
            debug!("Farmer piece getter upgrade didn't succeed");
            return Ok(None);
        };

        piece_getter.get_piece(piece_index).await
    }

    async fn get_pieces<'a>(
        &'a self,
        piece_indices: Vec<PieceIndex>,
    ) -> anyhow::Result<
        Box<dyn Stream<Item = (PieceIndex, anyhow::Result<Option<Piece>>)> + Send + Unpin + 'a>,
    > {
        let Some(piece_getter) = self.upgrade() else {
            debug!("Farmer piece getter upgrade didn't succeed");
            return Ok(Box::new(stream::iter(
                piece_indices
                    .into_iter()
                    .map(|piece_index| (piece_index, Ok(None))),
            )));
        };

        // TODO: This is necessary due to more complex lifetimes not yet supported by ouroboros, see
        //  https://github.com/someguynamedjosh/ouroboros/issues/112
        let stream_with_piece_getter =
            StreamWithPieceGetter::try_new_async_send(piece_getter, move |piece_getter| {
                piece_getter.get_pieces(piece_indices)
            })
            .await?;

        Ok(Box::new(stream_with_piece_getter))
    }
}

impl<FarmIndex, PV, NC> WeakFarmerPieceGetter<FarmIndex, PV, NC> {
    /// Try to upgrade to [`FarmerPieceGetter`] if there is at least one other instance of it alive
    pub fn upgrade(&self) -> Option<FarmerPieceGetter<FarmIndex, PV, NC>> {
        Some(FarmerPieceGetter {
            inner: self.inner.upgrade()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_piece_source_counts() {
        let counts = PieceSourceCounts {
            farmer_caches: 1,
            dsn_cache: 2,
            node: 3,
            plots: 4,
            dsn_archive: 5,
        };

        assert_eq!(
            super::format_piece_source_counts(&counts),
            "farmer caches: 1, DSN cache: 2, node: 3, plots: 4, DSN archive: 5"
        );
    }
}
