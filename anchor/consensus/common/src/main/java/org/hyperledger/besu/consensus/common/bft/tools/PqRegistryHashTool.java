/*
 * Copyright contributors to Besu.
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
package org.hyperledger.besu.consensus.common.bft.tools;

import java.nio.file.Path;
import java.nio.file.Paths;

import org.hyperledger.besu.consensus.common.bft.PqRegistryHash;

/**
 * AERE GENESIS BINDING: compute the canonical hash of a Falcon validator registry so it can be put
 * into genesis as {@code config.pqRegistryHash}.
 *
 * <p>This tool calls THE SAME code the startup guard calls. That is the whole point of it existing
 * as a class inside {@code consensus:common} rather than as a shell script: a tool that computed the
 * hash its own way would sooner or later disagree with the guard, and the operator would be told a
 * number that does not let any node start.
 *
 * <pre>
 *   java -cp &lt;besu lib&gt; org.hyperledger.besu.consensus.common.bft.tools.PqRegistryHashTool \
 *        &lt;registry-file&gt; [--chain-id N] [--block H] [--quiet]
 * </pre>
 *
 * <p>The registry file may be a legacy {@code .properties} registry, a bare JSON manifest, or a
 * genesis file carrying {@code config.aereFalconRegistry}; the format is sniffed.
 */
public final class PqRegistryHashTool {

  private PqRegistryHashTool() {}

  /**
   * Entry point.
   *
   * @param args registry file, then optional {@code --chain-id N}, {@code --block H}, {@code
   *     --quiet}
   */
  public static void main(final String[] args) {
    String file = null;
    long chainId = 2800L;
    long block = 0L;
    boolean quiet = false;
    boolean chainIdGiven = false;

    for (int i = 0; i < args.length; i++) {
      switch (args[i]) {
        case "--chain-id":
          chainId = Long.parseLong(require(args, ++i, "--chain-id"));
          chainIdGiven = true;
          break;
        case "--block":
          block = Long.parseLong(require(args, ++i, "--block"));
          break;
        case "--quiet":
          quiet = true;
          break;
        case "-h":
        case "--help":
          usage(System.out);
          return;
        default:
          if (args[i].startsWith("--")) {
            System.err.println("unknown option: " + args[i]);
            usage(System.err);
            System.exit(2);
          }
          file = args[i];
      }
    }
    if (file == null) {
      usage(System.err);
      System.exit(2);
      return;
    }

    final Path path = Paths.get(file);
    final PqRegistryHash.Registry reg;
    try {
      reg = PqRegistryHash.loadAuto(path);
    } catch (final PqRegistryHash.RegistryConfigException e) {
      System.err.println(e.getMessage());
      System.exit(3);
      return;
    }

    // AERE CANONICAL FINGERPRINT (2026-08-06). hashFor, not hashV1, and this is the line an
    // operator pastes into genesis. For a proof-bound (v2) registry the node's gate compares
    // hashV2; printing hashV1 here gives the whole fleet a value NOTHING on a node ever computes.
    // Measured on a network of seven on 2026-08-06: all seven start, all seven report the registry
    // loaded, and the chain stops at H-1. A wrong instruction is more dangerous than a missing one.
    //
    // hashV1 is also useless as an epoch identifier, which is the other reason it cannot merely be
    // kept alongside: the bind height is not in the v1 pre-image, so two rotation epochs of the same
    // fleet produce the SAME v1 number.
    final String canonical = PqRegistryHash.hashFor(reg, chainId);

    if (quiet) {
      System.out.println("0x" + canonical);
      return;
    }

    System.out.println("AERE PQC GENESIS-BINDING - canonical Falcon registry hash");
    System.out.println("  file          : " + reg.sourcePath());
    System.out.println("  source kind   : " + reg.kind());
    System.out.println("  entries       : " + reg.count());
    System.out.println("  address-bound : " + reg.addressBound());
    System.out.println("  chainId       : " + chainId + (chainIdGiven ? "" : "   (default)"));
    System.out.println(
        "  format        : "
            + (reg.proofBound()
                ? "v2, proof-bound, bindHeight=" + reg.bindHeight()
                : "v1, no binding proofs"));
    System.out.println();
    System.out.println(
        "  pqRegistryHash (canonical "
            + (reg.proofBound() ? "v2" : "v1")
            + ", THIS is the value for genesis):");
    System.out.println("      0x" + canonical);
    if (reg.proofBound()) {
      System.out.println();
      System.out.println(
          "  AERE HEIGHT BINDING: schedule this registry at block "
              + reg.bindHeight()
              + " AND NOWHERE ELSE. Every row's possession proof and validator claim sign that");
      System.out.println(
          "  height; a node handed this file at any other block refuses to start with");
      System.out.println("  AERE-PQC-REG-BIND-08.");
    }
    System.out.println();
    System.out.println("  legacy v0 concat hash (only for cross-checking the genesis alloc anchor");
    System.out.println("  slot that FalconSealSupport.parseManifest already computes; NOT the value");
    System.out.println("  pqRegistryHash is compared against):");
    System.out.println("      0x" + PqRegistryHash.hashV0Legacy(reg));
    System.out.println();
    System.out.println("  per-index fingerprints, keccak256(addr||pk) first 8 hex.");
    System.out.println("  Paste these next to another node's to find a differing row; they are");
    System.out.println("  digests, so they carry no key material:");
    for (final PqRegistryHash.Entry e : reg.entries()) {
      final byte[] a = e.address();
      System.out.println(
          "      ["
              + e.index()
              + "] "
              + PqRegistryHash.fingerprint(reg, e.index())
              + "  pkLen="
              + e.publicKey().length
              + (a == null ? "" : "  addr=0x" + hex(a)));
    }
    System.out.println();
    System.out.println("  Paste into genesis under \"config\":");
    System.out.println();
    // AERE HEIGHT BINDING: the recipe this tool prints has to be the recipe the node accepts.
    // Since 2026-08-06 a proof-bound registry scheduled at a block other than its bindHeight is
    // refused at startup, so printing one here would be manufacturing the configuration the node
    // rejects - in a file that goes to all seven nodes at once.
    final long at = block == 0L && reg.proofBound() ? reg.bindHeight() : block;
    if (reg.proofBound() && at != reg.bindHeight()) {
      System.err.println();
      System.err.println(
          "REFUSING TO PRINT A GENESIS FRAGMENT. --block "
              + block
              + " does not equal this registry's bindHeight "
              + reg.bindHeight()
              + ".");
      System.err.println(
          "  Every row of this file carries a Falcon possession proof and an ECDSA claim, and both");
      System.err.println(
          "  sign the bind height. Scheduling it from another block is an activation day no");
      System.err.println(
          "  validator signed, and a node handed it refuses to start (AERE-PQC-REG-BIND-08).");
      System.err.println(
          "  Either pass --block " + reg.bindHeight() + ", or re-run the key ceremony for block");
      System.err.println(
          "  " + block + " - which produces a DIFFERENT hash, because the height is inside it.");
      System.exit(4);
      return;
    }
    if (at == 0L) {
      System.out.println("      \"pqRegistryHash\": \"0x" + canonical + "\"");
      System.out.println();
      System.out.println("  (that binds from block 0. On a live chain use --block <H> instead, so");
      System.out.println("   the existing history stays completely unbound.)");
    } else {
      System.out.println("      \"pqRegistryHash\": [");
      System.out.println("        { \"block\": " + at + ", \"hash\": \"0x" + canonical + "\" }");
      System.out.println("      ]");
      System.out.println();
      System.out.println("  Every height below " + at + " stays unbound, so nothing already on");
      System.out.println("  the chain is affected. A later rotation is a further entry with a");
      System.out.println("  STRICTLY greater block.");
    }
  }

  private static String require(final String[] args, final int i, final String what) {
    if (i >= args.length) {
      System.err.println(what + " needs a value");
      System.exit(2);
    }
    return args[i];
  }

  private static String hex(final byte[] b) {
    final StringBuilder s = new StringBuilder(b.length * 2);
    for (final byte x : b) {
      s.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
    }
    return s.toString();
  }

  private static void usage(final java.io.PrintStream o) {
    o.println(
        "usage: PqRegistryHashTool <registry-file> [--chain-id N] [--block H] [--quiet]\n"
            + "  <registry-file>  a legacy .properties registry, a JSON manifest, or a genesis\n"
            + "                   file carrying config.aereFalconRegistry. Format is sniffed.\n"
            + "  --chain-id N     chain id bound into the hashed pre-image (default 2800)\n"
            + "  --block H        emit the genesis snippet as a height-bound schedule at H\n"
            + "  --quiet          print only 0x<hash>, for scripts\n"
            + "exit: 0 ok, 2 usage, 3 the registry file was rejected");
  }
}
