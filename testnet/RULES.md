# Aere Network public testnet: rules for validator operators

Version 1, 31 December 2026.

The public testnet is chain ID 28001. It runs the same consensus rules as mainnet, at its own heights. Its coins have no value and are not
AERE. In these rules "we" is the Aere Network project, which runs the validators the testnet started with, and "you" is an outside operator
that runs a node on it.

1. Unpaid. There is no payment, no deposit and no token to buy, on either side. A testnet seat earns nothing and promises nothing: not a
   mainnet seat, not a fee, not a place in any later program.
2. One operator, one seat. Entities under common control count as one operator.
3. Your keys stay with you. You generate them on your own machine. Nobody from the project will ever ask you for a private key, a payment
   or a deposit.
4. Run a signed release, unchanged. Check your copy against the signed statement before you build. A validator in the set does not run
   modified consensus code.
5. Follow the notices. Coordinated activations are announced on https://aere.network/operator-notices. Apply them in the announced window,
   or write to us before it closes if you cannot. Between the signed release that carries a
   change and the block at which it takes effect there are at least 72 hours; an urgent security fix can come with less, and its notice says so.
   (Added 2027-01-01.)
6. Seats are granted and removed by validator-set vote. We admit outside validators one at a time. A seat can be removed at any time: for a
   node that stays offline, for conflicting messages, for a missed activation, or because the test needs a different set. You can leave at
   any time: write to us first, so that the seat is voted out before you stop the node.
7. It is a test network. It can stall, be rolled back or be restarted from a new genesis, and its history can be discarded. Do not put
   anything of value on it.
8. Finding a weakness is welcome; hiding it is not. Report it to security@aere.network before you tell anyone else. Try attacks from a node
   that is not in the validator set, or agree a time with us first. Attack the protocol only: not machines, and not other operators' nodes
   by any other means.
9. What becomes public: your node's network address is visible to its peers, your validator identity and signing record are on the chain,
   and the name you give in your application may be listed on our pages. Do not apply under a name you do not want published. If you change
   your mind, write to us and we take the name off our pages; what is on the chain stays there.
10. What you may say: that you "operate a validator on the Aere Network public testnet". Not that you are a partner, and nothing about
    mainnet, a fee, a price or a listing.
11. No warranty and no liability, on either side, to the extent the law allows. Nothing here makes you our partner, agent or employee, or
    us yours. The software is open source under its own licences.
12. We may change these rules by publishing a new dated version here. These rules do not cover mainnet: a written operator agreement will
    be published on the Program page before the first outside seat is admitted on mainnet.

Contact: office@aere.network. Security reports: security@aere.network.
