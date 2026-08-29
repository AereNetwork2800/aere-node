/*
 * Copyright contributors to Besu / AERE Network.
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
 */
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * D-081: the Falcon signer registry has no usable rotation and no usable revocation.
 *
 * <p>WHAT IS MEASURED HERE, and why it is measured against the real classes rather than described.
 * {@code config.pqRegistryHash} is a SCHEDULE of {block, hash} entries, and the A8 dossier states
 * that "a later entry expresses a key rotation". This file asks whether that sentence survives
 * contact with the code that enforces it.
 *
 * <p>The enforcement side is {@link PqRegistryHash#matchesAt} and, on the block path, {@code
 * FalconSealSupport.registryBindingSatisfiedAt(height)}, which calls it. Both take exactly ONE
 * loaded registry, and the node loads exactly one file ({@code aere.falcon.registry}). The entry the
 * schedule makes active at a height decides which hash is required THERE. So after one rotation at
 * H2 there are two intervals with two different required hashes, and one file can satisfy at most
 * one of them.
 *
 * <p>The consequence is not cosmetic and it is not confined to the rotation moment. {@code
 * PqRegistryBindingRule} is a DETACHED rule, so it runs on the header-download path, and {@code
 * PqAnchorSyncModeGuard} refuses to start an armed node in anything but FULL sync. A node acquiring
 * history therefore validates every height, including the interval before the rotation. Holding the
 * post-rotation registry it is refused there; holding the pre-rotation registry it is refused at the
 * head. There is no third choice. ONE rotation makes the chain permanently unjoinable.
 *
 * <p>This is the lesson Cosmos ADR-016 writes down explicitly: a rotation scheme has to keep the
 * MAPPING FROM HEIGHT TO KEY SET, not only the current key set, or blocks signed under the old set
 * stop being verifiable. Cosmos may bound that history by the unbonding period. We may not: chain
 * 2800 has no unbonding period and a node syncing from genesis must verify every block that was ever
 * produced, so every entry ever scheduled has to stay loadable forever.
 *
 * <p>{@code rotationDoesNotBrickHistory} and {@code revocationDoesNotBrickHistory} are the
 * measurement. They FAIL while the defect is present and pass only when a node can be configured to
 * satisfy the binding at EVERY scheduled height at once. The other tests are controls: they assert
 * that the schedule really does express rotation and really does refuse a malformed one, so a
 * failure of the two measurements cannot be blamed on the fixture.
 */
// The D-081 label is our internal finding id. It names a fact about this
// code, not anything outside it.
public class PqRegistryRotationTest {

  private static final long CHAIN_ID = 2800L;

  /** First binding height: the height the post-quantum registry is first enforced from. */
  private static final long H1 = 12_000_000L;

  /** Rotation height: from here the chain requires the SECOND registry. */
  private static final long H2 = 12_100_000L;

  /** Falcon-512 public key length as this registry format stores it (bare h polynomial). */
  private static final int PK_LENGTH = 896;

  /** The seven validators of chain 2800. */
  private static final int N = 7;

  /**
   * One node configuration, expressed as the only question the consensus path ever asks it: does
   * the registry material this node holds satisfy the binding the chain requires at this height?
   *
   * <p>It is an interface and not a Registry so that the measurement can be stated once and asked of
   * every configuration a node can actually be put into. Today there is exactly one shape of answer,
   * {@link #single}, because a node loads one file. A repair that lets a node hold the whole
   * scheduled history adds a second shape here and the assertion below stops failing. Nothing in the
   * assertion has to change, which is the point: the property is fixed, the capability is what moves.
   */
  private interface NodeConfiguration {
    boolean satisfiesAt(long height);

    String describe();
  }

  private static NodeConfiguration single(
      final String name, final PqRegistryHash.Schedule schedule, final PqRegistryHash.Registry r) {
    return new NodeConfiguration() {
      @Override
      public boolean satisfiesAt(final long height) {
        return PqRegistryHash.matchesAt(schedule, r, height, CHAIN_ID);
      }

      @Override
      public String describe() {
        return "node holding only registry " + name;
      }
    };
  }

  // ---------------------------------------------------------------------------------------
  // Fixture. Two registries that differ in exactly one row, which is what both a rotation and a
  // revocation look like on the wire: index 3 stops being the key it was.
  // ---------------------------------------------------------------------------------------

  private static byte[] deterministicKey(final int index, final int generation) {
    final byte[] pk = new byte[PK_LENGTH];
    for (int i = 0; i < pk.length; i++) {
      pk[i] = (byte) ((i * 31) + (index * 7) + (generation * 101));
    }
    return pk;
  }

  private static byte[] address(final int index) {
    final byte[] a = new byte[20];
    for (int i = 0; i < a.length; i++) {
      a[i] = (byte) ((index * 17) + i);
    }
    return a;
  }

  private static String hex(final byte[] b) {
    final StringBuilder sb = new StringBuilder(b.length * 2);
    for (final byte x : b) {
      sb.append(String.format("%02x", x));
    }
    return sb.toString();
  }

  /**
   * A seven-row address-bound registry. {@code rotatedIndex} is the row whose key belongs to
   * generation 2; every other row is generation 1. Passing -1 gives the untouched registry.
   */
  private static Path writeRegistry(final Path dir, final String name, final int rotatedIndex)
      throws IOException {
    final StringBuilder sb = new StringBuilder();
    sb.append("count=").append(N).append('\n');
    for (int i = 0; i < N; i++) {
      sb.append(i).append('=').append(hex(deterministicKey(i, i == rotatedIndex ? 2 : 1))).append('\n');
      sb.append(i).append(".addr=").append(hex(address(i))).append('\n');
    }
    final Path p = dir.resolve(name);
    Files.write(p, sb.toString().getBytes(StandardCharsets.UTF_8));
    return p;
  }

  private static PqRegistryHash.Schedule scheduleOf(final String hashAtH1, final String hashAtH2) {
    final String json =
        "[{\"block\":"
            + H1
            + ",\"hash\":\"0x"
            + hashAtH1
            + "\"},{\"block\":"
            + H2
            + ",\"hash\":\"0x"
            + hashAtH2
            + "\"}]";
    final JsonNode node;
    try {
      node = new ObjectMapper().readTree(json);
    } catch (final IOException e) {
      throw new IllegalStateException(e);
    }
    return PqRegistryHash.parseSchedule(node, "D-081 fixture");
  }

  /** Every height at which the binding is enforced and could differ across the rotation. */
  private static List<Long> enforcedHeights() {
    final List<Long> heights = new ArrayList<>();
    heights.add(H1);
    heights.add(H1 + 1);
    heights.add(H2 - 1);
    heights.add(H2);
    heights.add(H2 + 1);
    return heights;
  }

  /**
   * The configurations a node can ACTUALLY be put into with the code as it stands. A repair that
   * gives a node the whole scheduled history appends its configuration here; nothing else changes.
   */
  private static List<NodeConfiguration> availableConfigurations(
      final PqRegistryHash.Schedule schedule,
      final PqRegistryHash.Registry before,
      final PqRegistryHash.Registry after) {
    final List<NodeConfiguration> all = new ArrayList<>();
    all.add(single("BEFORE", schedule, before));
    all.add(single("AFTER", schedule, after));
    all.add(wholeHistory(schedule, before, after));
    return all;
  }

  /**
   * D-081 repair: the node holds the WHOLE scheduled history and resolves by height. This
   * configuration did not exist before the repair, which is why the assertion below could not be
   * satisfied by any node at all.
   */
  private static NodeConfiguration wholeHistory(
      final PqRegistryHash.Schedule schedule,
      final PqRegistryHash.Registry before,
      final PqRegistryHash.Registry after) {
    final List<PqRegistryHash.Registry> held = new ArrayList<>();
    held.add(before);
    held.add(after);
    final PqRegistryHash.RegistrySet set = PqRegistryHash.buildSet(schedule, held, CHAIN_ID);
    return new NodeConfiguration() {
      @Override
      public boolean satisfiesAt(final long height) {
        return PqRegistryHash.matchesAt(schedule, set, height, CHAIN_ID);
      }

      @Override
      public String describe() {
        return "node holding the whole scheduled history (" + set + ")";
      }
    };
  }

  // ---------------------------------------------------------------------------------------
  // Controls. If these fail, the fixture is wrong and the measurements below mean nothing.
  // ---------------------------------------------------------------------------------------

  @Test
  public void controlTheScheduleReallyDoesExpressARotation(@TempDir final Path dir)
      throws IOException {
    final PqRegistryHash.Registry before =
        PqRegistryHash.loadPropertiesRegistry(writeRegistry(dir, "before.properties", -1));
    final PqRegistryHash.Registry after =
        PqRegistryHash.loadPropertiesRegistry(writeRegistry(dir, "after.properties", 3));

    final String hashBefore = PqRegistryHash.hashV1(before, CHAIN_ID);
    final String hashAfter = PqRegistryHash.hashV1(after, CHAIN_ID);
    assertThat(hashBefore).isNotEqualTo(hashAfter);

    final PqRegistryHash.Schedule schedule = scheduleOf(hashBefore, hashAfter);
    assertThat(schedule.enforced()).isTrue();
    assertThat(schedule.entries()).hasSize(2);

    // Below the first entry nothing is bound: the 11.8 million existing blocks stay untouched.
    assertThat(PqRegistryHash.requiredHashAt(schedule, H1 - 1)).isEmpty();
    assertThat(PqRegistryHash.requiredHashAt(schedule, H1).orElseThrow().hash()).isEqualTo(hashBefore);
    assertThat(PqRegistryHash.requiredHashAt(schedule, H2 - 1).orElseThrow().hash())
        .isEqualTo(hashBefore);
    assertThat(PqRegistryHash.requiredHashAt(schedule, H2).orElseThrow().hash()).isEqualTo(hashAfter);
  }

  @Test
  public void controlAMalformedScheduleIsRefused(@TempDir final Path dir) throws IOException {
    final PqRegistryHash.Registry before =
        PqRegistryHash.loadPropertiesRegistry(writeRegistry(dir, "before.properties", -1));
    final String h = PqRegistryHash.hashV1(before, CHAIN_ID);
    final String json =
        "[{\"block\":" + H2 + ",\"hash\":\"0x" + h + "\"},{\"block\":" + H1 + ",\"hash\":\"0x" + h + "\"}]";
    final JsonNode node = new ObjectMapper().readTree(json);
    assertThatThrownBy(() -> PqRegistryHash.parseSchedule(node, "D-081 fixture"))
        .isInstanceOf(PqRegistryHash.RegistryConfigException.class)
        .hasMessageContaining("STRICTLY INCREASING");
  }

  // ---------------------------------------------------------------------------------------
  // THE MEASUREMENT.
  // ---------------------------------------------------------------------------------------

  @Test
  public void rotationDoesNotBrickHistory(@TempDir final Path dir) throws IOException {
    final PqRegistryHash.Registry before =
        PqRegistryHash.loadPropertiesRegistry(writeRegistry(dir, "before.properties", -1));
    final PqRegistryHash.Registry after =
        PqRegistryHash.loadPropertiesRegistry(writeRegistry(dir, "after.properties", 3));
    final PqRegistryHash.Schedule schedule =
        scheduleOf(
            PqRegistryHash.hashV1(before, CHAIN_ID), PqRegistryHash.hashV1(after, CHAIN_ID));

    final List<Long> heights = enforcedHeights();
    final List<NodeConfiguration> configurations =
        availableConfigurations(schedule, before, after);

    final List<String> report = new ArrayList<>();
    NodeConfiguration complete = null;
    for (final NodeConfiguration c : configurations) {
      final List<Long> refused = new ArrayList<>();
      for (final long h : heights) {
        if (!c.satisfiesAt(h)) {
          refused.add(h);
        }
      }
      report.add(c.describe() + " is refused at " + refused);
      if (refused.isEmpty()) {
        complete = c;
      }
    }

    assertThat(complete)
        .withFailMessage(
            "ROTATION IS NOT USABLE: one scheduled rotation at height %d leaves NO node configuration "
                + "that "
                + "satisfies the registry binding at every enforced height. %s. A node that cannot "
                + "satisfy the binding at a height cannot import a header at that height "
                + "(PqRegistryBindingRule is DETACHED, so it runs on the header-download path), and "
                + "PqAnchorSyncModeGuard forces FULL sync when the anchor is armed, so every node "
                + "acquiring history must pass through the pre-rotation interval AND reach the head. "
                + "Using the rotation mechanism once therefore makes the chain permanently "
                + "unjoinable. A rotation scheme must keep the whole HEIGHT-TO-KEY-SET mapping "
                + "loadable, not only the current entry.",
            H2,
            String.join("; ", report))
        .isNotNull();
  }

  @Test
  public void revocationDoesNotBrickHistory(@TempDir final Path dir) throws IOException {
    // Revocation is the same wire shape as rotation and is measured separately because it is the
    // case with a deadline: a compromised Falcon key has to stop counting, and the operator has no
    // reason to be able to re-sync afterwards only by luck.
    final PqRegistryHash.Registry withCompromised =
        PqRegistryHash.loadPropertiesRegistry(writeRegistry(dir, "compromised.properties", -1));
    final PqRegistryHash.Registry revoked =
        PqRegistryHash.loadPropertiesRegistry(writeRegistry(dir, "revoked.properties", 5));
    final PqRegistryHash.Schedule schedule =
        scheduleOf(
            PqRegistryHash.hashV1(withCompromised, CHAIN_ID),
            PqRegistryHash.hashV1(revoked, CHAIN_ID));

    NodeConfiguration complete = null;
    final List<String> report = new ArrayList<>();
    for (final NodeConfiguration c : availableConfigurations(schedule, withCompromised, revoked)) {
      boolean all = true;
      final List<Long> refused = new ArrayList<>();
      for (final long h : enforcedHeights()) {
        if (!c.satisfiesAt(h)) {
          all = false;
          refused.add(h);
        }
      }
      report.add(c.describe() + " is refused at " + refused);
      if (all) {
        complete = c;
      }
    }

    assertThat(complete)
        .withFailMessage(
            "REVOCATION IS NOT USABLE: revoking one signer at height %d leaves NO node "
                + "configuration that satisfies the binding at every enforced height. %s. The "
                + "revocation is expressible and is not usable: performing it costs the ability to "
                + "acquire the chain.",
            H2,
            String.join("; ", report))
        .isNotNull();
  }

  @Test
  public void theKeySetInForceBelowTheRotationIsTheOldOne(@TempDir final Path dir)
      throws IOException {
    // Coverage alone would be satisfied by a set that answered every height with the same registry.
    // This is the positive proof that the height actually selects: an old block resolves to the OLD
    // key set, which is the whole reason the history is kept.
    final PqRegistryHash.Registry before =
        PqRegistryHash.loadPropertiesRegistry(writeRegistry(dir, "before.properties", -1));
    final PqRegistryHash.Registry after =
        PqRegistryHash.loadPropertiesRegistry(writeRegistry(dir, "after.properties", 3));
    final PqRegistryHash.Schedule schedule =
        scheduleOf(PqRegistryHash.hashV1(before, CHAIN_ID), PqRegistryHash.hashV1(after, CHAIN_ID));
    final List<PqRegistryHash.Registry> held = new ArrayList<>();
    held.add(before);
    held.add(after);
    final PqRegistryHash.RegistrySet set = PqRegistryHash.buildSet(schedule, held, CHAIN_ID);

    assertThat(set.coversWholeSchedule()).isTrue();
    assertThat(PqRegistryHash.registryAt(schedule, set, H1 - 1)).isEmpty();
    assertThat(PqRegistryHash.registryAt(schedule, set, H2 - 1).orElseThrow()).isSameAs(before);
    assertThat(PqRegistryHash.registryAt(schedule, set, H2).orElseThrow()).isSameAs(after);

    // And the two really do differ at the rotated index, so "same registry everywhere" could not
    // have produced the answers above.
    assertThat(PqRegistryHash.fingerprint(before, 3))
        .isNotEqualTo(PqRegistryHash.fingerprint(after, 3));
    assertThat(PqRegistryHash.fingerprint(before, 0)).isEqualTo(PqRegistryHash.fingerprint(after, 0));
  }

  @Test
  public void aMissingHistoricalRegistryIsNamedAndFailsClosed(@TempDir final Path dir)
      throws IOException {
    // The repair must not turn "I do not hold that registry" into "fine". An uncovered entry is
    // named by height and refuses at exactly the heights it governs, and nowhere else.
    final PqRegistryHash.Registry before =
        PqRegistryHash.loadPropertiesRegistry(writeRegistry(dir, "before.properties", -1));
    final PqRegistryHash.Registry after =
        PqRegistryHash.loadPropertiesRegistry(writeRegistry(dir, "after.properties", 3));
    final PqRegistryHash.Schedule schedule =
        scheduleOf(PqRegistryHash.hashV1(before, CHAIN_ID), PqRegistryHash.hashV1(after, CHAIN_ID));

    final List<PqRegistryHash.Registry> onlyAfter = new ArrayList<>();
    onlyAfter.add(after);
    final PqRegistryHash.RegistrySet partial =
        PqRegistryHash.buildSet(schedule, onlyAfter, CHAIN_ID);

    assertThat(partial.coversWholeSchedule()).isFalse();
    assertThat(partial.uncoveredEntryBlocks()).containsExactly(H1);
    assertThat(PqRegistryHash.matchesAt(schedule, partial, H1, CHAIN_ID)).isFalse();
    assertThat(PqRegistryHash.matchesAt(schedule, partial, H2 - 1, CHAIN_ID)).isFalse();
    assertThat(PqRegistryHash.matchesAt(schedule, partial, H2, CHAIN_ID)).isTrue();
    // Below the schedule nothing is enforced, so an incomplete set still leaves history alone.
    assertThat(PqRegistryHash.matchesAt(schedule, partial, H1 - 1, CHAIN_ID)).isTrue();
    // And a null set is refused wherever a binding is active, never passed over.
    assertThat(PqRegistryHash.matchesAt(schedule, (PqRegistryHash.RegistrySet) null, H1, CHAIN_ID))
        .isFalse();
  }

  @Test
  public void theOperatorConfigurationStringProducesACoveringSet(@TempDir final Path dir)
      throws IOException {
    // WHY THIS EXISTS, and it is a gap the other six leave open on purpose-by-omission. Every one of
    // them reaches the covering configuration by calling PqRegistryHash.buildSet with a list of
    // Registry objects the test built itself. No operator can do that. What an operator can do is
    // write a comma-separated list of FILE PATHS into aere.falcon.registry.history, and the node
    // turns that string into the same set through parseRegistryPaths + loadAuto
    // (FalconSealSupport.verifyRegistryBindingOrAbort, the D-081 block). If that route were broken
    // the other six would still be green and the capability would still not be usable, which is the
    // exact shape of "a green result in a reduced environment is true and worthless".
    //
    // So this measurement starts from the STRING and ends at the same property the measurement
    // tests assert: satisfied at every enforced height.
    final Path beforePath = writeRegistry(dir, "before.properties", -1);
    final Path afterPath = writeRegistry(dir, "after.properties", 3);
    final PqRegistryHash.Registry before = PqRegistryHash.loadPropertiesRegistry(beforePath);
    final PqRegistryHash.Registry after = PqRegistryHash.loadPropertiesRegistry(afterPath);
    final PqRegistryHash.Schedule schedule =
        scheduleOf(PqRegistryHash.hashV1(before, CHAIN_ID), PqRegistryHash.hashV1(after, CHAIN_ID));

    // Written the way an operator writes it: one string, comma separated, with the sloppy spacing
    // a unit file actually carries. The node's own file is the FIRST element of the held list, so
    // the string names the OTHER one; here both are named, which is also legal and must not
    // double-count.
    final String configured = " " + beforePath + " , " + afterPath + " ,";
    final List<Path> paths = PqRegistryHash.parseRegistryPaths(configured);
    assertThat(paths).hasSize(2);

    final PqRegistryHash.RegistrySet set = PqRegistryHash.loadSet(schedule, paths, CHAIN_ID);
    assertThat(set.coversWholeSchedule()).isTrue();
    assertThat(set.uncoveredEntryBlocks()).isEmpty();

    final List<Long> refused = new ArrayList<>();
    for (final long h : enforcedHeights()) {
      if (!PqRegistryHash.matchesAt(schedule, set, h, CHAIN_ID)) {
        refused.add(h);
      }
    }
    assertThat(refused)
        .withFailMessage(
            "ROTATION IS NOT USABLE on the route an operator can actually take: the history list %s "
                + "parses "
                + "and loads, and the resulting set is still refused at %s. The library can express "
                + "the whole height-to-key-set mapping but the configuration string cannot reach "
                + "it, so the rotation remains expressible and not usable.",
            configured, refused)
        .isEmpty();

    // Positive proof that the string, not luck, did the selecting: below the rotation the OLD file
    // is in force, at and above it the NEW one.
    assertThat(PqRegistryHash.registryAt(schedule, set, H2 - 1).orElseThrow())
        .isNotSameAs(PqRegistryHash.registryAt(schedule, set, H2).orElseThrow());

    // And the failure direction on the same route: a history string that names only one of the two
    // files leaves the other entry uncovered, named by height, and refusing exactly there.
    final PqRegistryHash.RegistrySet partial =
        PqRegistryHash.loadSet(
            schedule, PqRegistryHash.parseRegistryPaths(afterPath.toString()), CHAIN_ID);
    assertThat(partial.uncoveredEntryBlocks()).containsExactly(H1);
    assertThat(PqRegistryHash.matchesAt(schedule, partial, H1, CHAIN_ID)).isFalse();
  }
}
