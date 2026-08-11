/*
 * Copyright contributors to Besu / Aere Network.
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

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * REGISTRY SCHEDULE TOOL. The tool that writes and checks the two configuration values without
 * which the height-indexed registry repair changes nothing.
 *
 * <p>WHY IT LIVES IN THE CONSENSUS MODULE AND NOT IN A SCRIPT. The value being computed is a
 * keccak digest over a domain-separated, length-prefixed, chain-bound pre-image, and the node
 * refuses to start when what it computes differs by one bit from what genesis names. A second
 * implementation in another language is a second thing that can drift, and the drift would show up
 * as seven validators refusing to start. This tool calls the SAME methods the node calls, from the
 * same jar, so "the tool says the hash is X" and "the node computes X" cannot come apart. Run it
 * from a node's own distribution:
 *
 * <pre>
 *   java -cp 'besu/lib/*' org.hyperledger.besu.consensus.common.bft.PqRegistryHashTool \
 *        verify --chain-id 2800 --genesis &lt;config-dir&gt;/genesis.json \
 *        --history &lt;config-dir&gt;/falcon/registry-epoca-0.properties
 * </pre>
 *
 * <p>THREE VERBS.
 *
 * <ul>
 *   <li>{@code hash} prints the canonical hash of every registry file named. This is the value
 *       that goes into genesis.
 *   <li>{@code generate} prints the exact genesis fragment and the exact
 *       {@code aere.falcon.registry.history} line, given an arming height and one registry file per
 *       epoch. It writes nothing by itself: arming is a founder decision, and a tool that edits a
 *       live genesis is a tool that can arm a chain by accident.
 *   <li>{@code verify} recomputes everything from the files on THIS machine and answers one
 *       question: is there a scheduled height this node could not resolve. Exit 0 green, 1 red, 2
 *       not measurable.
 * </ul>
 *
 * <p>THE NEGATIVE CONTROL IS A VERB, not a promise: {@code verify --CONTROL-NEGATIV} changes one
 * hex digit of the first required hash in memory and requires the verification to go RED. A check
 * that has never failed cannot be trusted, so the tool proves it can fail every time it is run
 * that way.
 */
public final class PqRegistryHashTool {

  private PqRegistryHashTool() {}

  /**
   * Entry point.
   *
   * @param args the verb and its options
   */
  public static void main(final String[] args) {
    System.exit(run(args));
  }

  /**
   * The tool, as a function of its arguments, so a test can drive it without exiting the JVM.
   *
   * @param args the verb and its options
   * @return 0 green, 1 red, 2 not measurable
   */
  public static int run(final String[] args) {
    if (args.length == 0) {
      utilizare();
      return 2;
    }
    final Map<String, String> o = optiuni(args);
    final long chainId = Long.parseLong(o.getOrDefault("chain-id", "2800"));
    try {
      switch (args[0]) {
        case "hash":
          return hash(o, chainId);
        case "generate":
          return generate(o, chainId);
        case "verify":
          return verify(o, chainId);
        default:
          utilizare();
          return 2;
      }
    } catch (final PqRegistryHash.RegistryConfigException e) {
      System.out.println("RED: " + e.getMessage());
      return 1;
    } catch (final RuntimeException e) {
      System.out.println("NOT MEASURED: " + e);
      return 2;
    }
  }

  // ---------------------------------------------------------------------------------------------

  private static int hash(final Map<String, String> o, final long chainId) {
    final List<Path> files = files(o, "registry");
    if (files.isEmpty()) {
      System.out.println("NOT MEASURED: --registry <file>[,<file>...] is missing");
      return 2;
    }
    System.out.println("chainId=" + chainId + "  (goes INTO the pre-image; 2800 and 442807 give different hashes for the same registry)");
    for (final Path p : files) {
      final PqRegistryHash.Registry r = PqRegistryHash.loadAuto(p);
      // AERE CANONICAL FINGERPRINT (2026-08-06): hashFor, not hashV1. For a registry that carries
      // binding proofs, hashV1 is a number NOTHING in the node ever compares against: the guard
      // compares hashFor, that is hashV2. The same mistake, in the `generate` verb below, writes
      // into genesis a hash the node will never recognise, and then all seven start and the chain
      // stops at H-1. On top of that, hashV1 does NOT tell two rotation epochs of the same fleet
      // apart, because the bind height does not enter the v1 pre-image; so it cannot serve even as
      // an epoch identifier for diagnostics.
      System.out.println(
          "0x"
              + PqRegistryHash.hashFor(r, chainId)
              + "  "
              + p
              + "  (entries="
              + r.count()
              + ", address-bound="
              + r.addressBound()
              + ", format="
              + (r.proofBound() ? "v2, bind-height=" + r.bindHeight() : "v1, no proofs")
              + ")");
    }
    return 0;
  }

  // ---------------------------------------------------------------------------------------------

  private static int generate(final Map<String, String> o, final long chainId) {
    final String armingHeightRaw = o.get("arming-height");
    if (armingHeightRaw == null) {
      System.out.println("NOT MEASURED: --arming-height <H> is missing. The first entry of the");
      System.out.println("              schedule must be EXACTLY at aere.pq.anchorBlock: a later");
      System.out.println("              first entry leaves the arming height with no scheduled registry.");
      return 2;
    }
    final long h = Long.parseLong(armingHeightRaw);
    final List<Path> files = files(o, "registry");
    if (files.isEmpty()) {
      System.out.println("NOT MEASURED: --registry is missing");
      return 2;
    }
    // The epochs: the first at the arming height, then one per --rotation <height>=<file>.
    final Map<Long, Path> epoci = new LinkedHashMap<>();
    epoci.put(h, files.get(0));
    for (final String rot : list(o.get("rotation"))) {
      final int eq = rot.indexOf('=');
      if (eq < 0) {
        System.out.println("NOT MEASURED: --rotation is written <height>=<file>, got: " + rot);
        return 2;
      }
      epoci.put(Long.parseLong(rot.substring(0, eq).trim()), Path.of(rot.substring(eq + 1).trim()));
    }

    final List<Long> inaltimi = new ArrayList<>(epoci.keySet());
    inaltimi.sort(Long::compare);
    if (inaltimi.get(0) != h) {
      System.out.println("RED: the first epoch is at " + inaltimi.get(0) + ", not at the arming height " + h);
      return 1;
    }

    // NO COMMENT INSIDE THE FRAGMENT, and that is a measurement, not a matter of taste. The first
    // form of this method put the file path after every entry, as `// /path/registry.json`.
    // The fragment LOOKS fine and CANNOT BE USED: genesis is read with Jackson without
    // ALLOW_COMMENTS, so a node handed one of those refuses to start with
    // [AERE-PQC-REG-LOAD-13] "Unexpected character ('/')", and it then refuses EVERY header from
    // the arming height upwards. Measured 2026-08-06, with two controls that reproduce the refusal.
    // Whatever is explanation is printed outside the JSON, on lines beginning with #.
    final StringBuilder json = new StringBuilder();
    json.append("    \"pqRegistryHash\": [\n");
    final StringBuilder history = new StringBuilder();
    final StringBuilder harta = new StringBuilder();
    for (int i = 0; i < inaltimi.size(); i++) {
      final long b = inaltimi.get(i);
      final Path p = epoci.get(b);
      final PqRegistryHash.Registry reg = PqRegistryHash.loadAuto(p);
      // AERE CANONICAL FINGERPRINT (2026-08-06). THIS IS THE DANGEROUS VERB: what is printed here
      // gets pasted into genesis, and genesis is the document all seven nodes hold identical.
      // hashV1 next to a registry that carries proofs writes into genesis a number the node's guard
      // (hashFor) never produces, so all seven nodes start, all report the registry loaded, and the
      // chain stops at H-1. A wrong indication is more dangerous than a missing one.
      final String hash = PqRegistryHash.hashFor(reg, chainId);
      // AERE SIGNED-HEIGHT CHECK (2026-08-06). The recipe we print has to be the one the NEW code
      // accepts. Since 2026-08-06 the node refuses to start (AERE-PQC-REG-BIND-08) on a registry
      // forced in at a height its proofs did not sign. If the tool printed that recipe, it would
      // manufacture exactly the configuration the node rejects, and it would do so in a file that
      // reaches all seven at once.
      if (reg.proofBound() && reg.bindHeight() != b) {
        System.out.println(
            "RED: registry "
                + p
                + " has bind height "
                + reg.bindHeight()
                + ", while here it is scheduled from block "
                + b
                + ". The two numbers must be EQUAL: every row of the registry carries a proof of "
                + "possession and a claim, and both sign the bind height. A registry forced in from "
                + "another block is an activation day no validator signed, and the node refuses to "
                + "start on it with AERE-PQC-REG-BIND-08. It is not repaired by editing the "
                + "bindHeight field: the proofs are over it, and the file would no longer load at "
                + "all (AERE-PQC-REG-BIND-03). It is repaired either by scheduling the epoch at "
                + reg.bindHeight()
                + ", or by re-signing the registry for "
                + b
                + ", which means the key ceremony and a NEW hash.");
        return 1;
      }
      json.append("      {\"block\": ").append(b).append(", \"hash\": \"0x").append(hash).append("\"}");
      if (i < inaltimi.size() - 1) {
        json.append(',');
      }
      json.append('\n');
      harta.append("#    block ").append(b).append("  ->  ").append(p.toAbsolutePath()).append('\n');
      if (history.length() > 0) {
        history.append(',');
      }
      history.append(p.toAbsolutePath());
    }
    json.append("    ]");

    System.out.println("# 1. In the genesis of chain " + chainId + ", inside the \"config\" object:");
    System.out.println("#    The fragment below is VALID JSON and is pasted as it stands. No comments");
    System.out.println("#    are added to it: genesis is read WITHOUT ALLOW_COMMENTS and the node refuses to start.");
    System.out.println(json);
    System.out.println("# Which registry file stands behind each epoch:");
    System.out.print(harta);
    System.out.println();
    System.out.println("# 2. On EVERY node, the second client included, in BESU_OPTS:");
    System.out.println("-Daere.falcon.registry.history=" + history);
    System.out.println();
    System.out.println("# 3. The order, and it is not negotiable: the registry files are placed on all");
    System.out.println("#    seven AND the hash goes into genesis BEFORE the restart. A node armed");
    System.out.println("#    without a schedule refuses every header from the arming height upwards.");
    System.out.println("# 4. After they are placed, on each node:");
    System.out.println("#    PqRegistryHashTool verify --chain-id " + chainId + " --genesis <genesis> --history <list>");
    return 0;
  }

  // ---------------------------------------------------------------------------------------------

  private static int verify(final Map<String, String> o, final long chainId) {
    final String genesisRaw = o.get("genesis");
    if (genesisRaw == null) {
      System.out.println("NOT MEASURED: --genesis <file> is missing");
      return 2;
    }
    final Path genesis = Path.of(genesisRaw);
    if (!Files.isReadable(genesis)) {
      System.out.println("NOT MEASURED: genesis cannot be read: " + genesis);
      return 2;
    }

    PqRegistryHash.Schedule schedule = PqRegistryHash.loadScheduleFromGenesis(genesis);
    if (!schedule.enforced()) {
      System.out.println(
          "RED: "
              + genesis
              + " does not carry config.pqRegistryHash. The height-indexed registry schedule "
              + "exists, it is complete, and it is OFF. A node armed without a schedule falls back "
              + "on TODAY's registry and says ACCEPTED for a header it has bound to no "
              + "height.");
      return 1;
    }

    boolean controlNegativ = o.containsKey("CONTROL-NEGATIV");
    if (controlNegativ) {
      schedule = strica(schedule);
      System.out.println(
          "NEGATIVE CONTROL: the first required hash was changed by ONE hex character, in memory. "
              + "The verification below MUST come out RED.");
    }

    final List<Path> history = files(o, "history");
    final List<PqRegistryHash.Registry> tinute = new ArrayList<>();
    for (final Path p : history) {
      tinute.add(PqRegistryHash.loadAuto(p));
    }
    if (tinute.isEmpty()) {
      System.out.println(
          "WARNING: --history is empty, so no registry was loaded. On a real node the signing "
              + "registry is added automatically; here it is asked for explicitly, so that nothing "
              + "is reported green on the strength of what was not measured.");
    }

    final PqRegistryHash.RegistrySet set = PqRegistryHash.buildSet(schedule, tinute, chainId);

    System.out.println("chainId          = " + chainId);
    System.out.println("genesis          = " + genesis);
    System.out.println("schedule source  = " + schedule.source());
    System.out.println("epochs scheduled = " + schedule.entries().size());
    for (final PqRegistryHash.ScheduleEntry e : schedule.entries()) {
      final boolean acoperita = !set.uncoveredEntryBlocks().contains(e.block());
      System.out.println(
          "  block " + e.block() + "  0x" + e.hash() + "  " + (acoperita ? "COVERED" : "NOT COVERED"));
    }
    System.out.println("registries held  = " + set.count());
    for (final Path p : history) {
      // AERE CANONICAL FINGERPRINT: hashFor. This line sits immediately under the list of scheduled
      // epochs printed with their hashes; two numbers laid one under the other so that they get
      // compared by eye, and computed with two different functions, are a comparison that can never
      // match.
      final PqRegistryHash.Registry r = PqRegistryHash.loadAuto(p);
      System.out.println(
          "  "
              + PqRegistryHash.hashFor(r, chainId)
              + "  "
              + p
              + (r.proofBound() ? "  (bind-height=" + r.bindHeight() + ")" : "  (v1)"));
    }
    final String armareRaw = o.get("arming-height");
    int rc = 0;
    // AERE SIGNED-HEIGHT CHECK: the registries that reproduce the required hash and did NOT sign
    // that height. This is exactly what the node now refuses to start on; until 2026-08-06 the node
    // started and the tool said nothing.
    for (final PqRegistryHash.Misbound m : set.misbound()) {
      System.out.println(
          "RED: "
              + m.registryPath()
              + " reproduces the hash required at block "
              + m.entryBlock()
              + ", but its proofs sign height "
              + m.signedHeight()
              + ". The node refuses to start with AERE-PQC-REG-BIND-08.");
      rc = 1;
    }
    if (armareRaw != null) {
      final long h = Long.parseLong(armareRaw);
      final long prima = schedule.entries().get(0).block();
      if (prima != h) {
        System.out.println(
            "RED: the first entry of the schedule is at "
                + prima
                + ", while aere.pq.anchorBlock is "
                + h
                + ". They must be EQUAL. If the first entry is higher, the heights between H and it "
                + "are bound to nothing and the node falls back on the head registry exactly where "
                + "the certificate begins to matter.");
        rc = 1;
      } else {
        System.out.println("OK: the first epoch is exactly at the arming height " + h + ".");
      }
    } else {
      System.out.println(
          "NOT MEASURED: --arming-height was not given, so it was NOT checked that the first "
              + "epoch coincides with aere.pq.anchorBlock.");
    }

    final List<Long> neacoperite = set.uncoveredEntryBlocks();
    if (!neacoperite.isEmpty()) {
      System.out.println(
          "RED: heights "
              + neacoperite
              + " are covered by NOTHING this node holds. Every header from such a height upwards "
              + "will be REFUSED, and a node syncing from genesis stops there. Name the missing "
              + "file in aere.falcon.registry.history.");
      rc = 1;
    } else {
      System.out.println("OK: every epoch in the schedule is covered by a registry this node holds.");
    }

    // Positive probe: the registry in force at the height of every epoch resolves right now.
    for (final PqRegistryHash.ScheduleEntry e : schedule.entries()) {
      final Optional<PqRegistryHash.Registry> r =
          PqRegistryHash.registryAt(schedule, set, e.block());
      if (r.isEmpty()) {
        System.out.println("RED: registryAt(" + e.block() + ") resolves nothing.");
        rc = 1;
      } else if (!PqRegistryHash.matchesAt(schedule, set, e.block(), chainId)) {
        System.out.println("RED: registryAt(" + e.block() + ") resolves a registry with a different hash.");
        rc = 1;
      }
    }

    if (controlNegativ) {
      if (rc == 1) {
        System.out.println("NEGATIVE CONTROL OK: with a single character changed, the verification is RED.");
        return 0;
      }
      System.out.println(
          "NEGATIVE CONTROL FAILED: a hash was changed and the verification stayed GREEN. The "
              + "verification cannot be trusted.");
      return 1;
    }
    System.out.println(rc == 0 ? "GREEN" : "RED");
    return rc;
  }

  // ---------------------------------------------------------------------------------------------

  /** Change exactly one hex digit of the first required hash, through the real parser. */
  private static PqRegistryHash.Schedule strica(final PqRegistryHash.Schedule s) {
    final StringBuilder sb = new StringBuilder("{\"config\":{\"pqRegistryHash\":[");
    for (int i = 0; i < s.entries().size(); i++) {
      final PqRegistryHash.ScheduleEntry e = s.entries().get(i);
      String h = e.hash();
      if (i == 0) {
        final char c = h.charAt(h.length() - 1);
        h = h.substring(0, h.length() - 1) + (c == '0' ? '1' : '0');
      }
      if (i > 0) {
        sb.append(',');
      }
      sb.append("{\"block\":").append(e.block()).append(",\"hash\":\"0x").append(h).append("\"}");
    }
    sb.append("]}}");
    try {
      final Path t = Files.createTempFile("aere-control-negativ-", ".json");
      t.toFile().deleteOnExit();
      Files.writeString(t, sb.toString());
      return PqRegistryHash.loadScheduleFromGenesis(t);
    } catch (final java.io.IOException io) {
      throw new IllegalStateException("cannot write the negative-control file: " + io, io);
    }
  }

  private static List<Path> files(final Map<String, String> o, final String cheie) {
    final List<Path> out = new ArrayList<>();
    for (final String s : list(o.get(cheie))) {
      out.add(Path.of(s));
    }
    return out;
  }

  private static List<String> list(final String raw) {
    final List<String> out = new ArrayList<>();
    if (raw == null || raw.isBlank()) {
      return out;
    }
    for (final String s : com.google.common.base.Splitter.on(',').split(raw)) {
      if (!s.trim().isEmpty()) {
        out.add(s.trim());
      }
    }
    return out;
  }

  private static Map<String, String> optiuni(final String[] args) {
    final Map<String, String> o = new LinkedHashMap<>();
    for (int i = 1; i < args.length; i++) {
      if (!args[i].startsWith("--")) {
        continue;
      }
      final String k = args[i].substring(2);
      if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
        final String prev = o.get(k);
        o.put(k, prev == null ? args[i + 1] : prev + "," + args[i + 1]);
        i++;
      } else {
        o.put(k, "");
      }
    }
    return o;
  }

  private static void utilizare() {
    System.out.println("The height-indexed registry schedule: hash, generate, verify.");
    System.out.println();
    System.out.println("  hash  --chain-id 2800 --registry <f>[,<f>...]");
    System.out.println("  generate --chain-id 2800 --arming-height <H> --registry <f>");
    System.out.println("            [--rotation <H2>=<f2> ...]");
    System.out.println("  verify  --chain-id 2800 --genesis <g.json> --history <f>[,<f>...]");
    System.out.println("            [--arming-height <H>] [--CONTROL-NEGATIV]");
    System.out.println();
    System.out.println("Exit code: 0 green, 1 red, 2 not measurable.");
  }
}
