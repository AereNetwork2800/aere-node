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
package org.hyperledger.besu.consensus.common.bft;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * AERE stage E (b), E09 review #3 (2026-11-10; AIP-22 10.5, 10.7): the PRODUCTION body of {@link FalconSealSupport#signWire},
 * which every E09 probe replaced (AereE09EmissionTest injects a WireSigner, AereE09ExportTest a mock): a real Falcon-512 key of
 * the fixture (PqV2Fixture row 0) loaded the way a validator loads its own (aere.falcon.key, a properties file), the singleton
 * built from it, and signWire called as the emitter calls it. Each probe asks the MOTIVE (the signature verifies under the key of
 * the row it names and over WIRE-1 only; another row, a signing that fails, a throw inside: empty, never a throw, never counted),
 * and reads the counter wiresSealed(), which nothing else reads. The plantings (an internal planting tool: e09-signwire-alt-rand,
 * e09-signwire-arunca, e09-signwire-necontat) make each one red from its assertion.
 *
 * <p>What it does NOT express: the v3 path of localAt (AerePqIdentity.keysFromV3: the row of the epoch in force, a next key);
 * below H_k the key and its file index are used, as here. The v3 row selection is the one signProposal/signPrepare/sign/
 * signRoundChange already use (the same localAt(h)), measured by their own probes, not by this class.
 */
public class AereE09SignWireTest {
  private static final long H = 41L;
  private static final Bytes32 WIRE1 = Bytes32.fromHexString("0x" + "a5".repeat(32));

  @TempDir Path tmp;

  @BeforeEach
  public void setUp() throws Exception {
    System.clearProperty("aere.falcon.key");
    resetFalconSingleton();
  }

  @AfterEach
  public void tearDown() throws Exception {
    System.clearProperty("aere.falcon.key");
    resetFalconSingleton();
  }

  @Test
  public void signWireSignsWireOneWithTheKeyOfTheRowItNamesAndCountsIt() throws Exception {
    final FalconSealSupport f = withKey(0, PqV2Fixture.privateKey(0), PqV2Fixture.publicKey(0));
    final long before = f.wiresSealed();
    final Optional<Bytes> sig = f.signWire(H, 0, WIRE1);
    assertThat(sig).as("the wire seal of row 0, signed by the production body").isPresent();
    final SealScheme.PublicHandle row0 = SealSchemes.FALCON_512.parsePublicKey(PqV2Fixture.publicKey(0)).orElseThrow();
    final SealScheme.PublicHandle row1 = SealSchemes.FALCON_512.parsePublicKey(PqV2Fixture.publicKey(1)).orElseThrow();
    assertThat(SealSchemes.FALCON_512.verify(row0, WIRE1.toArray(), sig.get().toArray()))
        .as("it verifies under the key of row 0, over WIRE-1")
        .isTrue();
    assertThat(SealSchemes.FALCON_512.verify(row0, Bytes32.ZERO.toArray(), sig.get().toArray()))
        .as("and over nothing else")
        .isFalse();
    assertThat(SealSchemes.FALCON_512.verify(row1, WIRE1.toArray(), sig.get().toArray()))
        .as("and under no other row's key")
        .isFalse();
    assertThat(f.wiresSealed() - before).as("wiresSealed counts the one signing").isEqualTo(1);
  }

  @Test
  public void signWireRefusesAnotherRowAndCountsNothing() throws Exception {
    final FalconSealSupport f = withKey(0, PqV2Fixture.privateKey(0), PqV2Fixture.publicKey(0));
    final long before = f.wiresSealed();
    assertThat(f.signWire(H, 1, WIRE1)).as("this node holds the key of row 0, not of row 1: nothing signed").isEmpty();
    assertThat(f.wiresSealed() - before).as("a refusal is not counted").isZero();
  }

  @Test
  public void signWireNeverThrowsAndCountsNothingWhenSomethingInsideThrows() throws Exception {
    final FalconSealSupport f = withKey(0, PqV2Fixture.privateKey(0), PqV2Fixture.publicKey(0));
    final long before = f.wiresSealed();
    // the catch branch: an absent WIRE-1 makes the body throw inside its try (wire1.toArray()); the emitter must get "empty"
    final Bytes32 absent = Optional.<Bytes32>empty().orElse(null);
    final AtomicReference<Optional<Bytes>> got = new AtomicReference<>();
    assertThatCode(() -> got.set(f.signWire(H, 0, absent))).as("signWire never throws").doesNotThrowAnyException();
    assertThat(got.get()).as("a throw inside is an empty seal (the message is not sent: E-04)").isEmpty();
    assertThat(f.wiresSealed() - before).as("nothing counted").isZero();
  }

  @Test
  public void signWireWithAKeyThatCannotSignIsEmptyAndCountsNothing() throws Exception {
    final FalconPrivateKeyParameters good = PqV2Fixture.privateKey(0);
    final FalconPrivateKeyParameters broken =
        new FalconPrivateKeyParameters(
            good.getParameters(), new byte[] {1}, good.getG(), good.getSpolyF(), PqV2Fixture.publicKey(0));
    final FalconSealSupport f = withKey(0, broken, PqV2Fixture.publicKey(0));
    final long before = f.wiresSealed();
    final AtomicReference<Optional<Bytes>> got = new AtomicReference<>();
    assertThatCode(() -> got.set(f.signWire(H, 0, WIRE1))).as("signWire never throws").doesNotThrowAnyException();
    assertThat(got.get()).as("a signing that fails is an empty seal").isEmpty();
    assertThat(f.wiresSealed() - before).as("nothing counted").isZero();
  }

  @Test
  public void signWireWithoutAKeySignsNothing() {
    final FalconSealSupport f = FalconSealSupport.instance();
    assertThat(f.signWire(H, 0, WIRE1)).as("no aere.falcon.key: signing is off").isEmpty();
    assertThat(f.wiresSealed()).isZero();
  }

  // ------------------------------------------------------------------------------------------------- helpers

  private FalconSealSupport withKey(final int index, final FalconPrivateKeyParameters priv, final byte[] pk) throws Exception {
    final Path key = tmp.resolve("falcon-key-" + index + ".properties");
    Files.writeString(
        key,
        "index="
            + index
            + "\nf="
            + Bytes.wrap(priv.getSpolyf()).toHexString()
            + "\ng="
            + Bytes.wrap(priv.getG()).toHexString()
            + "\nF="
            + Bytes.wrap(priv.getSpolyF()).toHexString()
            + "\npk="
            + Bytes.wrap(pk).toHexString()
            + "\n");
    System.setProperty("aere.falcon.key", key.toAbsolutePath().toString());
    resetFalconSingleton();
    return FalconSealSupport.instance();
  }

  private static void resetFalconSingleton() throws Exception {
    final Field f = FalconSealSupport.class.getDeclaredField("instance");
    f.setAccessible(true);
    f.set(null, null);
  }
}
