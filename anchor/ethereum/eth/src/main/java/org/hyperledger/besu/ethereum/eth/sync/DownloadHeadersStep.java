/*
 * Copyright ConsenSys AG.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Modifications Copyright contributors to the Aere Network.
 *
 * This file was modified by contributors to the Aere Network, as required by section 4(b) of the
 * Apache License 2.0. The copyright header above is the upstream one and is left exactly as it was
 * found, as section 4(c) requires. The change itself is in patches/0003-aere-pq-anchor.patch.
 */
package org.hyperledger.besu.ethereum.eth.sync;

import static java.util.Collections.emptyList;
import static java.util.concurrent.CompletableFuture.completedFuture;

import org.hyperledger.besu.ethereum.ProtocolContext;
import org.hyperledger.besu.ethereum.core.BlockHeader;
import org.hyperledger.besu.ethereum.eth.manager.EthContext;
import org.hyperledger.besu.ethereum.eth.manager.peertask.PeerTaskExecutorResponseCode;
import org.hyperledger.besu.ethereum.eth.manager.peertask.PeerTaskExecutorResult;
import org.hyperledger.besu.ethereum.eth.manager.peertask.task.GetHeadersFromPeerTask;
import org.hyperledger.besu.ethereum.eth.sync.range.RangeHeaders;
import org.hyperledger.besu.ethereum.eth.sync.range.SyncTargetRange;
import org.hyperledger.besu.ethereum.eth.sync.tasks.DownloadHeaderSequenceTask;
import org.hyperledger.besu.ethereum.eth.sync.tasks.exceptions.InvalidBlockException;
import org.hyperledger.besu.ethereum.mainnet.HeaderValidationMode;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSchedule;
import org.hyperledger.besu.ethereum.mainnet.ProtocolSpec;
import org.hyperledger.besu.plugin.services.MetricsSystem;
import org.hyperledger.besu.util.FutureUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class DownloadHeadersStep
    implements Function<SyncTargetRange, CompletableFuture<RangeHeaders>> {
  private static final Logger LOG = LoggerFactory.getLogger(DownloadHeadersStep.class);
  private final ProtocolSchedule protocolSchedule;
  private final ProtocolContext protocolContext;
  private final EthContext ethContext;
  private final ValidationPolicy validationPolicy;
  private final int headerRequestSize;
  private final MetricsSystem metricsSystem;

  public DownloadHeadersStep(
      final ProtocolSchedule protocolSchedule,
      final ProtocolContext protocolContext,
      final EthContext ethContext,
      final ValidationPolicy validationPolicy,
      final int headerRequestSize,
      final MetricsSystem metricsSystem) {
    this.protocolSchedule = protocolSchedule;
    this.protocolContext = protocolContext;
    this.ethContext = ethContext;
    this.validationPolicy = validationPolicy;
    this.headerRequestSize = headerRequestSize;
    this.metricsSystem = metricsSystem;
  }

  @Override
  public CompletableFuture<RangeHeaders> apply(final SyncTargetRange checkpointRange) {
    final CompletableFuture<List<BlockHeader>> taskFuture = downloadHeaders(checkpointRange);
    final CompletableFuture<RangeHeaders> processedFuture =
        taskFuture.thenApply(headers -> processHeaders(checkpointRange, headers));
    FutureUtils.propagateCancellation(processedFuture, taskFuture);
    return processedFuture;
  }

  private CompletableFuture<List<BlockHeader>> downloadHeaders(final SyncTargetRange range) {
    if (range.hasEnd()) {
      LOG.debug(
          "Downloading headers for range {} to {}",
          range.getStart().getNumber(),
          range.getEnd().getNumber());
      if (range.getSegmentLengthExclusive() == 0) {
        // There are no extra headers to download.
        return completedFuture(emptyList());
      }
      return DownloadHeaderSequenceTask.endingAtHeader(
              protocolSchedule,
              protocolContext,
              ethContext,
              range.getEnd(),
              range.getSegmentLengthExclusive(),
              validationPolicy,
              metricsSystem)
          .run();
    } else {
      LOG.debug("Downloading headers starting from {}", range.getStart().getNumber());
      return ethContext
          .getScheduler()
          .scheduleServiceTask(
              () -> {
                GetHeadersFromPeerTask task =
                    new GetHeadersFromPeerTask(
                        range.getStart().getHash(),
                        range.getStart().getNumber(),
                        headerRequestSize,
                        0,
                        GetHeadersFromPeerTask.Direction.FORWARD,
                        protocolSchedule);
                PeerTaskExecutorResult<List<BlockHeader>> taskResult =
                    ethContext.getPeerTaskExecutor().execute(task);
                if (taskResult.responseCode() != PeerTaskExecutorResponseCode.SUCCESS
                    || taskResult.result().isEmpty()) {
                  return CompletableFuture.failedFuture(
                      new RuntimeException("Unable to download headers for range " + range));
                }
                final List<BlockHeader> downloaded = taskResult.result().get();
                // AERE SINCRONIZARE (2026-08-02): validate the OPEN-ENDED range too.
                try {
                  validateOpenEndedRange(range, downloaded);
                } catch (final RuntimeException e) {
                  return CompletableFuture.failedFuture(e);
                }
                return CompletableFuture.completedFuture(downloaded);
              });
    }
  }

  /**
   * AERE SINCRONIZARE (2026-08-02). Apply the SAME validation policy to the open-ended range that
   * the closed ranges already get.
   *
   * <p>The defect, read in this file and then measured on a running network. {@link
   * #downloadHeaders} has two branches and the choice between them is not "syncing or not", it is
   * {@link SyncTargetRange#hasEnd()}. A closed range goes to {@code
   * DownloadHeaderSequenceTask.endingAtHeader}, which validates every header it accepts under
   * {@code validationPolicy}. The open-ended range - the one at the tip, when the range source
   * could not obtain a further range boundary from the peer - went to a bare {@code
   * GetHeadersFromPeerTask} and was handed onward with nothing checked but the hash chaining that
   * {@code RangeHeadersValidationStep} does at the join. With the default header request size of
   * 200 that is the last 199 blocks of every catch-up, which is the whole of a short one.
   *
   * <p>The consequence for the certificate anchor was measured: an honest node with its data
   * directory deleted imported headers whose certificate had been tampered with, in silence,
   * because the only rule that binds the certificate to the block hash is detached and detached
   * rules run in exactly the branch this range does not take. The attached copy of that rule now
   * catches such a header at import in any case; this method makes it fail one pipeline stage
   * earlier, before bodies are fetched for a range that is going to be thrown away, and restores
   * the property that the tail of a sync is checked exactly like the rest of it.
   *
   * <p>Fail closed on every path: a range whose headers do not form a chain from {@code
   * range.getStart()} is rejected here rather than trimmed or accepted.
   *
   * @param range the open-ended range these headers were requested for
   * @param headers the headers as the peer returned them, ascending from {@code range.getStart()}
   */
  private void validateOpenEndedRange(
      final SyncTargetRange range, final List<BlockHeader> headers) {
    if (headers.isEmpty()) {
      return;
    }
    final BlockHeader start = range.getStart();
    BlockHeader parent;
    int index;
    if (headers.getFirst().equals(start)) {
      // The usual shape: the peer echoes the header we asked to start from.
      parent = start;
      index = 1;
    } else if (headers.getFirst().getParentHash().equals(start.getHash())) {
      parent = start;
      index = 0;
    } else {
      throw InvalidBlockException.fromInvalidBlock(
          String.format(
              "AERE-SYNC-TAIL-01: open-ended range starting at #%d (%s) came back beginning at #%d "
                  + "(%s), which neither is that header nor descends from it",
              start.getNumber(),
              start.getHash(),
              headers.getFirst().getNumber(),
              headers.getFirst().getHash()),
          headers.getFirst());
    }

    final HeaderValidationMode mode = validationPolicy.getValidationModeForNextBlock();
    for (int i = index; i < headers.size(); i++) {
      final BlockHeader header = headers.get(i);
      if (!header.getParentHash().equals(parent.getHash())
          || header.getNumber() != parent.getNumber() + 1L) {
        throw InvalidBlockException.fromInvalidBlock(
            String.format(
                "AERE-SYNC-TAIL-01: open-ended range does not form a chain at #%d (%s); previous "
                    + "header was #%d (%s)",
                header.getNumber(), header.getHash(), parent.getNumber(), parent.getHash()),
            header);
      }
      final ProtocolSpec protocolSpec = protocolSchedule.getByBlockHeader(header);
      if (!protocolSpec
          .getBlockHeaderValidator()
          .validateHeader(header, parent, protocolContext, mode)) {
        LOG.warn(
            "AERE-SYNC-TAIL-01: header #{} ({}) of the OPEN-ENDED range failed {} validation. This "
                + "is the branch that used to accept the last {} headers of every recovery without "
                + "running a single header rule.",
            header.getNumber(),
            header.getHash(),
            mode,
            headerRequestSize - 1);
        throw InvalidBlockException.fromInvalidBlock(header);
      }
      parent = header;
    }
  }

  private RangeHeaders processHeaders(
      final SyncTargetRange checkpointRange, final List<BlockHeader> headers) {
    if (checkpointRange.hasEnd()) {
      final List<BlockHeader> headersToImport = new ArrayList<>(headers);
      headersToImport.add(checkpointRange.getEnd());
      return new RangeHeaders(checkpointRange, headersToImport);
    } else {
      List<BlockHeader> headersToImport = headers;
      if (!headers.isEmpty() && headers.getFirst().equals(checkpointRange.getStart())) {
        headersToImport = headers.subList(1, headers.size());
      }
      return new RangeHeaders(checkpointRange, headersToImport);
    }
  }
}
