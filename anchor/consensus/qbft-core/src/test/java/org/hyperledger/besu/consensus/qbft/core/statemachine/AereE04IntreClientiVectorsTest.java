/*
 * Copyright contributors to the Aere Network.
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
package org.hyperledger.besu.consensus.qbft.core.statemachine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import org.hyperledger.besu.consensus.common.bft.ConsensusRoundIdentifier;
import org.hyperledger.besu.consensus.qbft.core.messagedata.QbftV1;
import org.hyperledger.besu.consensus.qbft.core.messagewrappers.QbftMessageDecoder;
import org.hyperledger.besu.consensus.qbft.core.payload.MessageFactory;
import org.hyperledger.besu.consensus.qbft.core.types.QbftBlockCodec;
import org.hyperledger.besu.consensus.qbft.core.types.QbftMessage;
import org.hyperledger.besu.cryptoservices.NodeKey;
import org.hyperledger.besu.cryptoservices.NodeKeyUtils;
import org.hyperledger.besu.datatypes.Hash;
import org.hyperledger.besu.ethereum.p2p.rlpx.wire.RawMessage;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

/**
 * AERE stage E (b), E04 (2026-11-04): the vectors of the cross-client run of the ROUND rule (AIP-22 10.6 entry 15) and of D-434 /
 * D-564 (the RoundChange round), signed by the first client's own MessageFactory, with the first client's verdict at its gate
 * (AereRoundGate before decoding, then its decoder). Written to {@code build/aere-e04-vectori.tsv} in the format of the cross-client
 * armature (name, type, wire hex), plus two columns the comparison reads (Besu verdict, reason); the second client judges the same
 * bytes with its decoder and its relay gate (nethermind-pqc/.../patches/e03-intre-clienti, JudecaPoarta05).
 */
public class AereE04IntreClientiVectorsTest {

  private static final long H = 200L;

  @Test
  public void writesTheRoundVectorsWithTheFirstClientsVerdict() throws IOException {
    final NodeKey key = NodeKeyUtils.generate();
    final QbftBlockCodec codec = mock(QbftBlockCodec.class);
    final MessageFactory f = new MessageFactory(key, codec);
    final Hash d = Hash.hash(Bytes.of(0x5e));
    final Map<String, QbftMessage> v = new LinkedHashMap<>();
    for (final int r : new int[] {0, 1, 1024, 1025, 5000, Integer.MAX_VALUE}) {
      v.put("prepare-r" + r, wire(QbftV1.PREPARE, f.createPrepare(new ConsensusRoundIdentifier(H, r), d).encode()));
      v.put("commit-r" + r, wire(QbftV1.COMMIT, f.createCommit(new ConsensusRoundIdentifier(H, r), d, key.sign(Bytes32.wrap(d.getBytes()))).encode()));
    }
    for (final int r : new int[] {1, 1000, 1001, 1025}) {
      v.put("roundchange-r" + r, wire(QbftV1.ROUND_CHANGE, f.createRoundChange(new ConsensusRoundIdentifier(H, r), Optional.empty()).encode()));
    }
    final List<String> out = new ArrayList<>();
    out.add("# AERE E04 (2026-11-04): name\ttype\twire\tbesu\treason");
    final Map<String, String> verdicts = new LinkedHashMap<>();
    for (final Map.Entry<String, QbftMessage> e : v.entrySet()) {
      final String type = e.getKey().substring(0, e.getKey().indexOf('-'));
      final String[] besu = judge(e.getValue(), codec);
      verdicts.put(e.getKey(), besu[0]);
      out.add(e.getKey() + "\t" + type + "\t" + e.getValue().getData().getData().toUnprefixedHexString() + "\t" + besu[0] + "\t" + besu[1]);
    }
    final Path p = Path.of("build", "aere-e04-vectori.tsv");
    Files.createDirectories(p.getParent());
    Files.write(p, out, StandardCharsets.UTF_8);
    // the first client's own verdicts, written beside the vectors and asserted here
    assertThat(verdicts.get("prepare-r1024")).isEqualTo("admis");
    assertThat(verdicts.get("prepare-r1025")).isEqualTo("refuzat");
    assertThat(verdicts.get("commit-r1024")).isEqualTo("admis");
    assertThat(verdicts.get("commit-r5000")).isEqualTo("refuzat");
    assertThat(verdicts.get("commit-r" + Integer.MAX_VALUE)).isEqualTo("refuzat");
    assertThat(verdicts.get("roundchange-r1025")).as("a RoundChange is not judged by the E04 gate (D-434 judges it at validation)").isEqualTo("admis");
  }

  private static QbftMessage wire(final int code, final Bytes data) {
    final RawMessage m = new RawMessage(code, data);
    return () -> m;
  }

  private static String[] judge(final QbftMessage m, final QbftBlockCodec codec) {
    final AereRoundGate.View view = AereRoundGate.peek(m);
    if (view == null) {
      return new String[] {"-", "the gate cannot read the frame"};
    }
    if (AereRoundGate.roundOutOfRange(view)) {
      return new String[] {"refuzat", "AERE-E04 round " + view.round + " outside [0, " + AereRoundGate.MAX_ROUND + "]"};
    }
    try {
      new QbftMessageDecoder().decode(m, codec);
      return new String[] {"admis", "-"};
    } catch (final RuntimeException e) {
      return new String[] {"refuzat", "decoder: " + String.valueOf(e.getMessage()).replace('\t', ' ')};
    }
  }
}
