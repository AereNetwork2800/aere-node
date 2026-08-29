/* AERE crypto-agility, step 2: a seal that names its scheme. The legacy FalconSeal cannot say
 * what mathematics signed it, so a certificate of FalconSeals can never carry a hybrid. This one
 * carries the one-byte scheme wire tag from {@link SealSchemes}, which is the whole difference. */
package org.hyperledger.besu.consensus.common.bft;

import java.util.Objects;

import org.apache.tuweni.bytes.Bytes;

/** One validator seal tagged with the scheme that produced it. Immutable. */
public final class SchemeSeal {

  private final byte schemeWireId;
  private final int validatorIndex;
  private final Bytes signature;

  /** @param schemeWireId the {@link SealScheme#wireId()} of the producing scheme
   *  @param validatorIndex the signer registry index, non-negative
   *  @param signature the raw signature bytes */
  public SchemeSeal(final byte schemeWireId, final int validatorIndex, final Bytes signature) {
    this.schemeWireId = schemeWireId;
    this.validatorIndex = validatorIndex;
    this.signature = signature;
  }

  /** The wire tag of the scheme that produced this seal. */
  public byte getSchemeWireId() {
    return schemeWireId;
  }

  /** The signer registry index. */
  public int getValidatorIndex() {
    return validatorIndex;
  }

  /** The raw signature bytes. */
  public Bytes getSignature() {
    return signature;
  }

  @Override
  public boolean equals(final Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof SchemeSeal that)) {
      return false;
    }
    return schemeWireId == that.schemeWireId
        && validatorIndex == that.validatorIndex
        && Objects.equals(signature, that.signature);
  }

  @Override
  public int hashCode() {
    return Objects.hash(schemeWireId, validatorIndex, signature);
  }

  @Override
  public String toString() {
    return "SchemeSeal{scheme=0x"
        + Integer.toHexString(schemeWireId & 0xff)
        + ", index="
        + validatorIndex
        + ", sig="
        + signature.size()
        + "B}";
  }
}
