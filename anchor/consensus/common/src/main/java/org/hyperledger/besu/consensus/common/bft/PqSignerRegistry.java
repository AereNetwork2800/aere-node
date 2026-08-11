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

import org.hyperledger.besu.datatypes.Address;

import org.apache.tuweni.bytes.Bytes;

/**
 * The index-to-signer view the anchor seals rule needs: which validator ADDRESS a registry index
 * belongs to, and whether a Falcon signature by that index verifies over a message.
 *
 * <p>This exists as an interface for one reason that matters and one that is convenience. The one
 * that matters: header validation must be able to state its dependency on the registry explicitly,
 * so the registry can be bound to consensus (genesis {@code pqRegistryHash}) rather than picked up
 * implicitly from a process-wide singleton whose contents are a local file. The convenience: a rule
 * with an injectable registry can be unit-tested without standing up the whole Falcon subsystem.
 *
 * <p>The production implementation is {@link #falconSealSupport()}, which resolves {@link
 * FalconSealSupport#instance()} LAZILY, per call. Lazily matters: constructing a rule must not
 * trigger the Falcon subsystem's start-up guards, because rules are constructed while the protocol
 * schedule is being built and the ONE place that deliberately forces those guards early is {@code
 * QbftBlockHeaderValidationRulesetFactory}, which does it explicitly.
 */
public interface PqSignerRegistry {

  /**
   * HEIGHT-INDEXED REGISTRY, LOOKUP HARDENING (a). The validator address bound to a registry index
   * AT A HEIGHT.
   *
   * <p>WHY THERE IS NO HEIGHT-LESS FORM HERE, and why this is the change and not a nicety. Until
   * 2026-08-06 this interface carried BOTH {@code addressForIndex(int)} and a {@code
   * addressForIndexAt(long,int)} whose body was {@code default { return addressForIndex(idx); }}.
   * That default is precisely the defect an adversarial review of 2026-08-02 measured: a registry
   * has no height argument, so a header that verified yesterday is refused the moment index 0's
   * Falcon key is rotated. The default made the defect INVISIBLE TO ITS OWN PROOF - that review's
   * probe injected a registry that overrides only the height-less pair, inherits the default, and
   * therefore returns exactly the same verdict on repaired and unrepaired code. A probe that cannot
   * go red is not a probe.
   *
   * <p>So the height-less pair is DELETED rather than deprecated, and both survivors are abstract.
   * The compiler is now the negative control: any implementation, test double included, that cannot
   * answer "at which height" fails to compile. The signing side keeps its height-less identity, but
   * on {@link FalconSealSupport} and under a name that cannot be mistaken for a verification path -
   * see {@code FalconSealSupport.localSigningAddress()}.
   *
   * <p>LOOKUP HARDENING (b-v2), 2026-08-06: this is the HISTORY half of the pair. It is reachable
   * only from the two header-validation rules, and it REFUSES an unbound height at or above the
   * arming height. The own-head half is {@link #addressForIndexAtOwnHead}, which carries the
   * measurement that forced the split.
   *
   * @param blockNumber the height of the header being validated
   * @param validatorIndex the index carried by a Falcon seal
   * @return the bound address, or null when the index is unregistered at that height, the registry
   *     active there is not address-bound, or no registry is covered there at all
   */
  Address addressForIndexAtHistoric(long blockNumber, int validatorIndex);

  /**
   * LOOKUP HARDENING (b-v2). The address bound to a registry index at a height, asked about THIS
   * NODE'S
   * OWN HEAD: a block this node is building, or the head it has just restarted onto.
   *
   * <p>WHY THIS SECOND NAME EXISTS, and it is a measurement and not a taste. The first shape of
   * hardening (b) refused every unbound height at or above the arming height and decided that from
   * the block NUMBER alone. On 2026-08-06 that turned six tests red - five in {@code
   * PqSealPersistenceTest}, the restart path, and one in {@code PqForkValidatorSetChangeTest}, the
   * proposer - and that test's message states the operational consequence in one line: the node
   * stops producing blocks. In all six the number handed to the guard was 1030 with an arming
   * height of 1000, which is exactly what a genuinely historical question at the same instant would
   * hand it.
   * There is no arithmetic on the height that separates the two. What separates them is WHO SUPPLIES
   * THE SUBJECT, and that is known at every call site and was being thrown away at the boundary.
   *
   * <p>THIS pair does not refuse for a missing height binding, because at this node's own head the
   * head registry IS the answer by construction, and a wrong local acceptance cannot manufacture
   * history: the certificate is re-checked by the other six through {@code PqAnchorSealsRule}, on
   * the HISTORIC pair, at the parent's height. The cost of a mistake here is one lost round, not a
   * branch. It still returns null when a schedule IS configured and covers this height with a
   * registry this node does not hold - that is not a missing binding, it is a node running a
   * registry the chain has moved off, and that must fail closed on every path.
   *
   * @param blockNumber this node's own head, or the block it is building
   * @param validatorIndex the registry index
   * @return the bound address, or null
   */
  Address addressForIndexAtOwnHead(long blockNumber, int validatorIndex);

  /**
   * HEIGHT-INDEXED REGISTRY, LOOKUP HARDENING (a). Verify a Falcon signature by a registry index AT
   * A HEIGHT. Must never
   * throw. Abstract for the reason given on {@link #addressForIndexAtHistoric}.
   *
   * @param blockNumber the height of the header carrying the seal
   * @param validatorIndex the signer's registry index
   * @param message the 32-byte message M that was signed
   * @param signature the Falcon-512 signature bytes
   * @return true iff a public key exists for the index at that height and the signature verifies
   */
  boolean verifyAtHistoric(long blockNumber, int validatorIndex, Bytes message, Bytes signature);

  /**
   * LOOKUP HARDENING (b-v2). Verify a Falcon signature over a block THIS NODE holds as its own head
   * or
   * is building right now. Never refuses for a missing height binding; see {@link
   * #addressForIndexAtOwnHead} for the measurement that forced the split and for what it still does
   * refuse.
   *
   * @param blockNumber this node's own head, or the block it is building
   * @param validatorIndex the signer's registry index
   * @param message the 32-byte message M that was signed
   * @param signature the Falcon-512 signature bytes
   * @return true iff a key exists for the index there and the signature verifies
   */
  boolean verifyAtOwnHead(long blockNumber, int validatorIndex, Bytes message, Bytes signature);

  /**
   * The production registry, backed by the Falcon subsystem singleton and resolved per call.
   *
   * @return a registry view over {@link FalconSealSupport#instance()}
   */
  static PqSignerRegistry falconSealSupport() {
    return new PqSignerRegistry() {
      @Override
      public Address addressForIndexAtHistoric(final long blockNumber, final int validatorIndex) {
        return FalconSealSupport.instance().addressForIndexAtHistoric(blockNumber, validatorIndex);
      }

      @Override
      public boolean verifyAtHistoric(
          final long blockNumber,
          final int validatorIndex,
          final Bytes message,
          final Bytes signature) {
        return FalconSealSupport.instance()
            .verifyAtHistoric(blockNumber, validatorIndex, message, signature);
      }

      @Override
      public Address addressForIndexAtOwnHead(final long blockNumber, final int validatorIndex) {
        return FalconSealSupport.instance().addressForIndexAtOwnHead(blockNumber, validatorIndex);
      }

      @Override
      public boolean verifyAtOwnHead(
          final long blockNumber,
          final int validatorIndex,
          final Bytes message,
          final Bytes signature) {
        return FalconSealSupport.instance()
            .verifyAtOwnHead(blockNumber, validatorIndex, message, signature);
      }

      @Override
      public String toString() {
        return "FalconSealSupport";
      }
    };
  }
}
