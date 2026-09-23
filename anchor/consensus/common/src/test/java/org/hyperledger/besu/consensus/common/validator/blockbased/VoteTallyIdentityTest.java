/*
 * AERE AIP-22 stage 3: the ONE place the validator set changes form. After block H_id - 1 the vote
 * tally holds the sorted post-quantum ids of the same members and open votes on addresses are gone;
 * at every other block (and disarmed) the tally is untouched.
 */
package org.hyperledger.besu.consensus.common.validator.blockbased;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.consensus.common.bft.AerePqIdentity;
import org.hyperledger.besu.consensus.common.bft.PqRegistryV3;
import org.hyperledger.besu.consensus.common.validator.ValidatorVote;
import org.hyperledger.besu.consensus.common.validator.VoteType;
import org.hyperledger.besu.datatypes.Address;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.TreeSet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

public class VoteTallyIdentityTest {

  private static final long H_ID = 1500;

  @AfterEach
  public void disarm() {
    AerePqIdentity.uninstall();
  }

  @Test
  public void theTallyTurnsIntoIdsAfterHidMinusOneAndDropsOpenVotes() throws Exception {
    final JsonNode v;
    try (InputStream in = getClass().getResourceAsStream("/aere/registry-v3/ok-epoch-a.json")) {
      v = new ObjectMapper().readTree(in);
    }
    final PqRegistryV3.Registry epoch =
        PqRegistryV3.load(v.get("manifest"), v.get("chainId").asLong(),
            List.of("falcon-512", "slh-dsa-sha2-128s"), null, true);
    final List<Address> addr = new ArrayList<>();
    final List<Address> id = new ArrayList<>();
    for (final PqRegistryV3.Row r : epoch.rows()) {
      addr.add(Address.wrap(Bytes.wrap(r.ecdsaAddress())));
      id.add(Address.wrap(Bytes.wrap(r.id())));
    }
    final TreeMap<Long, PqRegistryV3.Registry> epochs = new TreeMap<>();
    epochs.put(epoch.bindHeight(), epoch);

    // disarmed: nothing happens at any block
    final VoteTally before = new VoteTally(addr);
    before.translateToIds(H_ID - 1);
    assertThat(before.getValidators()).containsExactlyElementsOf(new TreeSet<>(addr));

    AerePqIdentity.install(new AerePqIdentity.Config(H_ID, epochs));
    final VoteTally t = new VoteTally(addr);
    final Address newcomer = Address.fromHexString("0x00000000000000000000000000000000000000cc");
    t.addVote(new ValidatorVote(VoteType.ADD, addr.get(0), newcomer));
    t.translateToIds(H_ID - 2);
    assertThat(t.getValidators()).containsExactlyElementsOf(new TreeSet<>(addr));
    t.translateToIds(H_ID - 1);
    assertThat(t.getValidators()).containsExactlyElementsOf(new TreeSet<>(id));
    // the open vote on an address is gone: two more votes for the newcomer would have reached the
    // majority of three with it; after the switch they do not
    t.addVote(new ValidatorVote(VoteType.ADD, id.get(1), newcomer));
    assertThat(t.getValidators()).doesNotContain(newcomer);
    t.translateToIds(H_ID);
    assertThat(t.getValidators()).hasSize(3);
  }
}
