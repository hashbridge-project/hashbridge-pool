# HashBridge: A Federated Self-Hosted Mining Pool

The HashBridge contributors  
dev@hashbridge.io  
hashbridge.io

Draft, December 2026

© 2026 The HashBridge contributors. Licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/).

**Abstract.** A federated mining pool would allow miners of any size to share the variance of finding blocks without giving one operator the power to build their blocks, hold their rewards and keep their accounts. Building block templates locally provides part of the solution, but the main benefits are lost if a trusted operator is still required to count the shares and divide the reward. We propose a solution in which miners connect to small servers, called hubs, each building blocks on its own validating node, and the hubs work on a single shared chain of shares. A hub signs a receipt for every share it accepts and commits the root of its whole ledger into the coinbase of each job it builds for the federation before any miner works on it. A share that meets the federation's target enters the share chain carrying that root and a list of the hub's miners, so a block found by any hub pays the miners of every hub from its coinbase, directly wherever the amount is large enough to be paid there. What a hub still holds is small and bounded. A miner checks its hub with a program run on its own machine, and most ways a hub can cheat leave a contradiction signed by the hub itself, which the miner can publish. While a federation is small, a hub may sell part of its miners' work to an existing pool on terms the miner can check, in a proportion that falls by a public rule as the federation grows. The federation requires minimal structure. It has no operator and keeps no accounts, and hubs can leave and rejoin at will, mining alone on their own templates while they are gone.

## 1. Introduction

Bitcoin mining has come to rely almost exclusively on pools serving as trusted third parties. A miner sends hashes to a pool. The pool decides what block those hashes are spent on, receives the reward when a block is found, and pays the miner from a ledger that only the pool can see. While the system works well enough for most miners, it still suffers from the inherent weaknesses of the trust based model.

The proof-of-work was meant to be one-CPU-one-vote [1]. A miner in a pool does not vote. Under the common mining protocol the miner is handed the pieces of a block header and never sees the transactions it is working to confirm. Which transactions enter a block, and which are left out, is the pool's choice alone. Because a larger pool pays more evenly, hashrate collects in a few of them, and a handful of operators now construct most of the blocks on the network. Each is a single place where a transaction can be excluded, by policy or under pressure.

The reward is paid to the pool. A miner's earnings exist as a balance in the pool's database until the balance passes a threshold the pool sets and the pool chooses to send it. A balance can be withheld, frozen, or made conditional on identification, and the miner has no claim to it that anyone else can verify.

The accounting cannot be checked. A miner can count its own shares but not the shares of others, so it cannot know whether its portion of a block was computed honestly, whether some of its shares were dropped, or whether work was credited to miners who do not exist. Paying a fixed price per share hides the variance without removing the trust. The operator must hold a reserve large enough to carry the variance itself, only large operators can, and so the most convenient way to be paid is also the strongest force toward concentration. A miner who believes it has been shorted can leave, but it has nothing to show anyone.

The alternatives each give something up. A miner working alone keeps its vote and its reward and takes all of the variance, which for a single machine means decades between blocks. The first peer-to-peer pools removed the operator by putting every miner on a shared chain of shares [3], but a share must be hard enough to keep that chain slow, so as the pool grows a small miner can no longer find one, and every participant must run a full node. Newer protocols let a miner declare its own template to a pool [5], or have a pool pay miners from the coinbase. Each repairs one fault and leaves the others: an operator still keeps the accounts, or one company still decides the split.

A pool must also be able to begin. A pool pays evenly only when it is large, so a new one has little to offer the miners it needs in order to grow, and the lead of the existing pools sustains itself. Few miners can wait months for a block for the sake of their independence.

What is needed is a mining pool based on cryptographic proof instead of trust, in which the party a miner connects to is small, replaceable, and unable to cheat without leaving evidence. In this paper, we propose a pool in two tiers. Miners connect to hubs, and a hub may be the miner's own. Hubs take part as equals in a share chain that fixes, by proof-of-work, how every block is paid. A hub's accounting is signed, committed before the work it accounts for, and checked by the miners it concerns. The system holds for a miner as long as the miner, or anyone acting for it, checks.

A federation is meant to be usable while it is small. A hub may sell part of its miners' work to an existing pool, under terms published in advance and a debt the miner can recompute, so that a miner earns from its first day. The part sold is set by a rule read from the share chain. It falls as the federation's hashrate grows, and reaches nothing when the federation can expect enough blocks to carry its miners alone. What is left at that point is a pool with no operator: blocks built on as many nodes as there are hubs, a division of each reward that no party can alter, and accounts that each miner checks for itself.

## 2. Shares and Receipts

We define a share as a block header whose hash meets a target easier than Bitcoin's. A share proves that work was done on one particular block, since the work cannot be moved to another. A hub hands out jobs, and a miner returns shares.

For every share it accepts, the hub signs a receipt [6] and keeps it for the miner to collect. The receipt names the hub, the miner, the hash of the share and the target it was credited at, and then states the ledger as the share left it: the miner's score, the total of all scores, and the multiplier in force.

```
      Share              Share              Share
  +------------+     +------------+     +------------+
  |   Header   |     |   Header   |     |   Header   |
  +-----+------+     +-----+------+     +-----+------+
        | credit           | credit           | credit
        v                  v                  v
     Receipt            Receipt            Receipt
  +------------+     +------------+     +------------+
  | Share Hash |     | Share Hash |     | Share Hash |
  | Score      |---->| Score      |---->| Score      |
  | Total      |     | Total      |     | Total      |
  | Hub's Sig  |     | Hub's Sig  |     | Hub's Sig  |
  +------------+     +------------+     +------------+
```

Scores favour recent work, so that a miner gains nothing by coming and going [2]. Rather than decay per submitted share—which would shrink the time window under high share rates and reward buffering—the hub advances decay by a fixed work clock. It pins a work quantum Q (difficulty 1,024 on mainnet, matching the share floor) and a multiplier D starting at 1. As accepted work w arrives, every whole quantum Q carried past the clock advances D before the share is credited:

```
    (k, carry)  <-  divmod(carry + w, Q)
    D           <-  D * a^k               a = 1 - 2^-26
    credit       =  floor(w / D)
    score       <-  score + credit        (the submitting miner's)
```

A miner's real score is its stored score times D. Decay therefore depends strictly on cumulative work (with a default work window of 2^68 hashes, configurable in the hub's published terms), never on how a miner splits its work into smaller or larger shares. Stored scores only grow, which makes them simple to check. When D becomes small the hub multiplies it into every score, resets it to 1 and signs a statement of the factor. All of it is done in fixed-point integers, so that any two implementations agree to the last bit.

Because a receipt states the score after its share, consecutive receipts must differ by the credit that share was due, once any rescaling the hub signed between them is applied. A miner that keeps its receipts holds a running total signed by the hub at every step.

The problem of course is that a receipt proves only what the hub told one miner. It does not prove that the hub's ledger says the same, and it says nothing of what the ledger holds for everyone else. A common solution is to trust the operator's database. We need a way for a miner to know that the ledger which will divide a reward is the one its receipts describe, and that it was fixed before the reward was known.

## 3. Committed Ledger

The solution we propose begins with a snapshot. Whenever a hub issues new work, at each new block and every half minute between, it freezes its table of scores. Each miner with a score becomes a leaf holding the miner's identity, its payout script, its stored score and its donation rate, the part of its earnings it gives to the project, which may be nothing. The leaves are sorted and hashed in a Merkle tree [7]. The tree root, the total, the multiplier and a sequence number form a snapshot header, and the hash of the header is the ledger root.

The hub puts the ledger root in the coinbase of the job before the job is issued.

```
                   Block Header
               +-----------------+
               | Prev Hash Nonce |
               |   Merkle Root   |
               +--------+--------+
                        |
                    Coinbase
               +-----------------+
               |   Ledger Root   |
               +--------+--------+
                        |
                 Snapshot Header
               +-----------------+
               | Seq  Total   D  |
               |    Tree Root    |
               +--------+--------+
                     /     \
                Hash01     Hash23
                /   \       /   \
            Leaf0 Leaf1 Leaf2 Leaf3
```

Every hash a miner performs on that job is a hash over a commitment to the ledger as it stood when the job was made. If the job yields a block, the ledger that divides its reward is already fixed in the block, and cannot be changed without redoing the proof-of-work. The hub may still lie in its ledger, but it must lie in advance, in public, and under its signature.

To check its place, a miner needs only its leaf and the branch of hashes linking the leaf to the root. The score in the leaf must be at least the score on any earlier receipt. The miner cannot see the truth of the other leaves, but it can see the total, and section 7 shows how the total is held to the work the hub can prove.

## 4. Hubs

A share chain needs shares to be rare, and section 11 shows that a small miner would wait days or years to find one. A hub exists to close that gap. It issues easy local shares, a few seconds apart for each machine, keeps the ledger described above, and takes part in the federation as one identity.

A hub is three programs under one operator: a validating Bitcoin node, the hub itself, and a share chain node. Block templates are built from that Bitcoin node. A farm, or any miner who cares to, runs its own hub and depends on no one. A miner too small to run one joins a community hub, and takes the operator's choice of transactions in exchange for the right to check everything else.

The steps to run a hub are as follows:

1) The hub freezes its ledger and commits the root in the coinbase of a new job.
2) Miners work on the job and return shares.
3) A share that meets Bitcoin's target is a block. A hub-assembled block is written durably to disk with its receipt and sent to the Bitcoin network first (retrying off-lock until accepted or the tip moves, releasing downstream dispatches after the first attempt or 500 ms so no block is lost to a crash or hung node).
4) An ordinary share that meets the federation's target is a hub-share, and is sent to the share chain before the hub's own accounting runs.
5) The hub credits the share at the difficulty of the job it was issued for and signs a receipt.
6) When a block matures, each part of its reward is divided by the ledger committed in the hub-share that earned it, never by the ledger of the day it is paid.

The order matters. Recording the block durably and submitting to Bitcoin first prevents a crash or slow node from losing a block, and dividing rewards by the committed ledger prevents paying for work done after the block was found.

When paying balances out of its own wallet, every distribution transaction spends and recreates a single dedicated on-chain payment anchor output, strictly one distribution in flight at a time, recorded in a hash-chained spend journal before broadcast or PSBT export. Even if an operator restores an older database backup or holds an unbroadcast offline PSBT, two competing payout chains spend the same anchor and cannot both confirm on-chain; any unrecognized anchor spend freezes payouts and new snapshots until reconciled.

If its share chain node stops, a hub carries on alone with its own templates and its own ledger, and declares the stretch publicly so that the work in it is not mistaken for federation work. Nothing a miner has earned depends on the hub being connected when the block is found.

## 5. Share Chain

Hubs do not trust each other, and they do not need to. They share a chain of hub-shares, derived from P2Poolv2 [4], which serves the federation as the block chain serves Bitcoin: a record of work that cannot be changed without redoing it.

Each share is a Bitcoin block header that fell short of Bitcoin's target, together with its coinbase, the Merkle branch joining the two, and a list of payees. The coinbase commits to the previous share, to any uncles, to the hub's ledger root and to the root of the payee list, so that all of them are bound by the share's proof-of-work.

```
     Miners         Miners         Miners
       |              |              |
    +-----+        +-----+        +-----+
    | Hub |        | Hub |        | Hub |     each on its own
    +--+--+        +--+--+        +--+--+     Bitcoin node
       |              |              |
  -----+--------------+--------------+-----
   +-------+    +-------+    +-------+
   | Share |<---| Share |<---| Share |<---    share chain
   +-------+    +-------+    +-------+
```

The share target adjusts continuously toward one share every 10 seconds [8]. Two hubs will often find shares at nearly the same moment, so a share may name up to three recent shares that lost the race as uncles. An uncle keeps nine tenths of its weight and the share that includes it earns the other tenth, which leaves no advantage in ignoring the work of others. Nodes follow the chain with the most work.

A block is paid according to a window of the last 120,960 shares, about two weeks, beginning some 17 hours behind the tip so that the window is settled before it is used. The weight of a share is its difficulty.

A node accepts a share from a peer only if:

1) Its proof-of-work meets the share target in force at its parent, and its time is later than the median of the eleven shares before it.
2) Its parent and its uncles are known, recent, fully validated (with each uncle's parent on the nephew's own ancestry), and not already counted.
3) Its payee list is well formed and hashes to the root the share commits.
4) It names no donation or fee of its own.
5) The payments in its coinbase are, byte for byte, those the window dictates.

The last rule is the one that makes a federation. A hub cannot work on the shared chain and divide the window in any way but the shared one, because its shares would be refused and its place in the window lost. If a share also meets Bitcoin's target, it is a block whose payments every hub has already agreed to.

The fourth rule keeps the window whole. A hub that could name a cut of its own on the blocks it found would be taxing the miners of every other hub, so a hub's fee and a miner's donation come only out of that hub's own part of the window, as the next section describes.

Shares carry no transactions but their coinbase, and the chain does not grow with hashrate, since more work makes shares harder and not more frequent. A federation is defined by its genesis share and a short file of parameters (binding ruleset version, payee limit, and uncle limit into the federation identifier). To join one, a hub needs the file and the address of one peer.

## 6. Payout

If the share chain credited only hubs, every hub would be a bank. Each share therefore carries a payee list of up to 16 entries, each an output script and a part of the share in units of 2^-32. The hub derives the list from the snapshot the share commits. For a miner with score s out of total T, donation rate b, and hub fee h:

```
    part = floor( 2^32 * s * (1 - b) * (1 - h) / T )
```

What the hub's miners donate is summed into one entry of the list, for the project's script, and whatever the list does not assign belongs to the hub's own script.

When a block is found, the weight of every share in the window is divided among that share's payees, the weights are summed by script, and the coinbase pays each script its portion of the reward.

```
                    Share Window
   +---------+  +---------+       +---------+
   | Share   |  | Share   |  ...  | Share   |
   | Hub A   |  | Hub B   |       | Hub A   |
   +----+----+  +----+----+       +----+----+
        |            |                 |
    Payee List   Payee List        Payee List
        |            |                 |
        +------------+--------+--------+
                              |
                          Coinbase
              +---------------------------------+
              | Miner | Miner | ... | Hub | Hub |
              +---------------------------------+
```

A block found by any hub thus pays the miners of every hub, directly, in the transaction that creates the coins. These outputs never pass through a hub, and no hub can stop them.

A coinbase cannot hold an output for everyone. Amounts under a dust limit, and the smallest of the miners' scripts once a block would have more than 500 outputs, are iteratively folded into the script of the hub they came through, and the hub owes them from its ledger; if distinct fallback scripts alone still exceed 500 after every foldable payee has folded, the smallest excess fallbacks are dropped and redistributed proportionally across the 500 surviving outputs. For a hub-share worth V in a block, a miner not paid by the coinbase is owed

```
    gross = floor( V * s * (1 - b) / T )
    net   = gross - floor( gross * h )
```

where s, T and b are read from the snapshot that share committed. The hub pays these balances in batched transactions when they pass a published threshold, or at a published interval if they are smaller and still worth sending. The fee and the threshold are the hub's to set, and section 7 shows how a miner holds the hub to the ones it was first shown.

## 7. Verification

It is possible to verify a hub without running one. A miner keeps its receipts and runs an auditor, a program on its own machine. Every answer a hub gives is signed, so a wrong answer is itself evidence. The auditor compares those answers with each other and with three sources the hub does not control: the share chain, the Bitcoin chain, and public relays to which the hub publishes its snapshot headers.

```
                 +---------+
     receipts    |         |    signed answers
    ------------>|         |<-------------------  Hub
                 | Auditor |
    Share Chain->|         |<- Bitcoin Chain
                 |         |<- Relays
                 +----+----+
                      |
                  Evidence
```

It applies twelve rules:

1) Recorded. A ledger committed after a receipt credits the miner at least what the receipt states.
2) Counted. Consecutive receipts differ by the credit each share was due, and the hub has issued at least as many receipts as the miner's own machine saw shares accepted (with two-sided excess checks bounded by a timestamped or drained counter so a live running miner never falsely accuses an honest hub).
3) Public. The snapshot the hub serves hashes to the root found on the share chain or in the block, and is the same one the hub published to the relays.
4) Included. The miner's leaf leads by its Merkle branch to the root.
5) Paid. Payments on the Bitcoin chain to the miner's script cover what the committed ledgers say it is owed, once the blocks have matured, with no duplicate settlement of the same obligation.
6) Listed. The payee list of each hub-share gives the miner's script at least the part its committed score dictates, and no block the hub admits to finding pays anything the window does not dictate.
7) Work conserved. The work the hub credited between two snapshots—checked by intersecting the score-derived bracket with the committed work clock—agrees with the work of the hub-shares the chain shows for that time. Too few shares mean work was credited that nobody did, which dilutes every real miner. Too many mean work was done and credited elsewhere. Honest declared fallback stretches are graded explicitly by unverified-work bounds (passing with a note when total unverified work is at most 2% and exiting as not judged above that) rather than issuing false fraud accusations.
8) Terms. Where a hub sells work to another pool, its terms form a signed hash chain, a change to them takes effect no sooner than a day after it is published, and none is backdated.
9) Obligation. What the hub owes for that work each day, recomputed from the receipts, the Bitcoin chain, the published terms and the donation rate the ledger commits, is no more than the hub says it owes.
10) Split. The portion of the miner's work sent to another pool each day is the portion the miner asked for.
11) Delivered. Where the hub sends work to the miner's own account at another pool, each such share has a signed receipt stating the pool's target and whether the share was sent, the receipts agree with the hub's signed list of the pool's answers, and the work agrees with what the pool itself reports to the miner.
12) Redeemable. Where the hub issues balances as blinded tokens, each issue was asked for under the miner's own signature, each signature of the hub's on a token is proved against its published keys, the public lists of tokens issued and spent sum to the totals the hub signs, and each token redeemed is paid on the Bitcoin chain.

When a rule fails, the proof is in most cases made of items the hub signed which contradict one another or the chain. The auditor can publish them. A hub's cheating then no longer depends on the word of the miner it cheated, and the evidence outlives the hub. A few checks rest on something only the miner holds, such as the count its own machine kept or the statement of another pool, and there a failure rests on the miner's word as well as the hub's signatures. A statistical rule fails on odds. Its items are signed and anyone can weigh them again, but they show that a hub is very probably cheating and not that it must be.

As such, the verification is reliable as long as the miner's view of the chains is honest, but it has limits. An auditor without its own Bitcoin node reads block headers from a public server and checks their proof-of-work, which a determined attacker with real hashrate could counterfeit. It reads the share chain from a share chain node: public federated TLS hubs expose a rate-limited read-only audit gateway by default, and miners without their own node should cross-check at least one independent operator's gateway. It counts any payment to the miner's script as the hub's, so a script that receives other money can hide a shortfall. It learns a hub's fee and thresholds the first time it runs and holds the hub to them afterwards, so the first reading is taken on trust. And an audit finds a cheat without undoing it. What a dishonest hub can take is whatever it holds at the time, which the design keeps small. Miners with more at stake will want to run their own hubs.

## 8. Variance

A federation has no reserve and promises nothing per share. Its miners are paid when its hubs find blocks, and while it is small that is seldom. Section 11 gives the figures. A miner with a power bill cannot wait two months for a block.

Until the federation can carry its miners alone, a hub may send part of each miner's work to an existing pool that pays per share. The two paths are kept apart, each with its own jobs, its own ledger and its own receipts. Where the pool accepts declared jobs [5], the hub still builds the template from its own node and the pool only prices the work. Where the pool speaks only the older protocol, the hub mines the pool's jobs, and the template for that part is the pool's. A pool's own job has no place for the hub's ledger root, and a hub may leave the root out of a job it declares to a pool, so on this path the ledger is held to the snapshot headers the hub signs and publishes.

On this path the hub is paid by the pool and owes its miners, so the debt must not depend on the hub's word. For each day the hub owes each miner

```
    due = W * (R / D_net) * (1 - p)
```

less the miner's donation and the hub's fee, where W is the miner's receipted work that day in units of difficulty, R the mean reward of the day's blocks, D_net the day's difficulty, the higher where it changes within the day, and p the pool's published fee. Every term comes from the miner's receipts, the Bitcoin chain, or terms the hub published in advance. The hub owes this whether the pool pays it or not. Because a dishonest miner could withhold pool-target shares on this arrangement, operator-custodied FPPS is disabled by default on mainnet unless an operator explicitly opts in with a funded exposure cap, forwarding-ratio circuit breaker, and per-miner withholding guard.

A hub may also let a miner name an account of its own at the other pool. That part of the miner's work is then sent to the pool under the miner's name, and the pool pays the miner directly. The hub takes no fee on it, holds nothing and owes nothing, and what remains to be checked is that the work was delivered. Each share on this path has a receipt saying whether it met the pool's target and was sent, and the miner sets the total beside the pool's own count.

A miner chooses its split with a word in the password field of its machine, balanced across all of a miner's concurrent connections under one shared deficit. It may fix a proportion, or let the split follow the federation's growth:

```
    f = clamp( E / B, floor, 1 )
```

where E is the number of Bitcoin blocks the federation should find in thirty days, read from the finalized share chain two UTC days prior (t - 2, settled a full day before UTC midnight so there is no midnight pending window), B is a target and the floor a least fraction, ten and one tenth unless the hub's published terms say otherwise. A miner's work goes to the federation in proportion f and to the other pool in proportion 1 - f. Anyone can recompute f from the share chain, so a hub cannot quietly keep its miners on the path that pays it better. As the federation grows the fraction rises without anyone deciding it, and when the federation can expect ten blocks a month by itself the other path receives nothing. The upstream path is meant to be removed by the federation's own growth.

If the other pool fails, the hub mines alone on its own templates while it tries its backups, and if none has taken its work within some minutes it sends everything to the federation until one does.

## 9. Identity and Privacy

The traditional pool keeps accounts: a name, a password, a balance, often a person. Here there are none. A miner names itself by putting a Bitcoin address in the username field of its machine. Its identity is a hash of the address's script, its payout script is the address, and the binding between the two holds by construction. There is nothing to register and nothing for a hub to approve.

A miner that wants a name apart from its address uses a key pair. It signs a statement binding the key to a payout script, and may later sign another. A change of script takes effect only after a delay of about a day, so that a stolen key cannot redirect a payment before its owner notices. A hub is also a key. It may rotate to a new one by a statement signed with both the old key and the new, and the auditor follows the chain of keys from any one it has seen.

A ledger that anyone can check is a ledger that anyone can read. The public can see that some identity holds some part of a hub's score, and a payout script that appears in a coinbase is there permanently. This is similar to the information Bitcoin itself releases. Privacy is kept as it is there, by keeping keys apart from names, and by using a fresh address when the link between two periods of mining should not be drawn.

A miner who wants more may take a balance its hub holds as blinded tokens [9, 10]. The hub signs each token without seeing it, and so cannot tell, when a token is later redeemed for bitcoin, which miner it was issued to. A token can be passed to someone else before it is redeemed. The tokens are promises of one hub and are worth what that hub is worth. The hub publishes each token it issues, still blinded, and a mark for each token spent, signs the totals, and limits the amount outstanding, so that its promises can be counted even though they cannot be traced.

## 10. What Remains

The design does not remove trust from a community hub. It bounds the trust and makes its abuse provable. What remains should be stated exactly.

A hub holds two kinds of balance: amounts folded out of coinbases as too small to pay there, and what it owes for work sold to another pool, from the day the work is done until the hub distributes. A hub that vanishes takes these with it. The second kind ends as the federation grows, with the path that produces it, and a miner who keeps its own account at the other pool never incurs it. The first kind does not end. A miner's part of a block is its part of the federation's hashrate, so the coinbase pays directly only a miner that is large enough against the whole, and only the largest of them once a coinbase would pass 500 outputs. With a limit of 10,000 satoshis and a reward of 3.125 bitcoins that is about one part in 31,250, or 3.2 TH/s in a federation of 100 PH/s and 288 TH/s in one of 9 EH/s. A smaller miner is paid through its hub at any size of federation, in batches, and what the hub holds for it is limited by the threshold and the interval the hub published, after the hundred blocks a reward takes to mature. Tokens issued against these balances are promises of the same hub, and are lost with it. Direct payment is the condition of a miner that is large enough, or that runs its own hub and finds shares on the share chain, not of every miner.

A hub can withhold a block it finds. It forfeits its own part of the reward by doing so, and nothing else prevents it, as in any pool.

A miner on a community hub works on the operator's choice of transactions. Only running a hub restores the vote.

Three of the rules are statistical. Work conservation compares the work of hub-shares with an expectation, the split is balanced over a day's work, and delivery to another pool is set beside that pool's count, so each has a tolerance below which a hub could shade the result. Section 11 gives the size of the first.

A stolen hub key can sign false history, and can sign a rotation to a key of the thief's, until the hub's own rotation is published and seen.

A majority of the share chain's work could, as on any proof-of-work chain, orphan the shares of others and so shape future windows. It could not alter a block already mined, nor forge a payee list, since each list is fixed by the work of its own share. The parameters of a federation are set when it begins, and changing them means beginning another.

## 11. Calculations

We consider why a small miner needs a hub. With one share every 10 seconds on the share chain, a miner of hashrate m in a federation of hashrate H finds a share on average every

```
    t = 10 s * H / m
```

| Miner | H = 100 PH/s | H = 1 EH/s | H = 9 EH/s |
| --- | --- | --- | --- |
| 1.2 TH/s | 9.6 days | 96 days | 2.4 years |
| 110 TH/s | 2.5 hours | 25 hours | 9.5 days |
| 234 TH/s | 1.2 hours | 12 hours | 4.5 days |
| 1 PH/s | 17 minutes | 2.8 hours | 25 hours |
| 10 PH/s | 1.7 minutes | 17 minutes | 2.5 hours |

A window of two weeks cannot fairly measure a miner who finds a share every 96 days. Below a few hundred terahashes a miner must be counted by something that sees its work more often, which is the hub.

We next consider how often a federation is paid. With the network at an assumed 900 EH/s, a federation of hashrate H expects 144 * H / 900 EH/s blocks a day:

| Federation | Blocks per day | Mean time between blocks | Blocks per 30 days | f |
| --- | --- | --- | --- | --- |
| 10 PH/s | 0.0016 | 625 days | 0.05 | 10% |
| 100 PH/s | 0.016 | 63 days | 0.48 | 10% |
| 1 EH/s | 0.16 | 6.3 days | 4.8 | 48% |
| 2.1 EH/s | 0.34 | 3.0 days | 10 | 100% |
| 9 EH/s | 1.4 | 17 hours | 43 | 100% |

The last column is the fraction of section 8. These are averages of a Poisson process, and the wait for any one block varies widely about its mean. A single machine of 234 TH/s mining alone would expect one block in about 73 years. Pooling does not raise what a miner earns on average. It only brings the average within reach, and no arrangement of shares brings it nearer than the federation's total hashrate allows.

Finally we consider how much a hub could dilute its miners with invented work before work conservation catches it. Suppose a fraction q of the work a hub credits is fictitious. The credited work implies an expected number L of hub-shares, but only real work finds shares, so the chain shows about (1 - q) L. The rule weighs the work of the shares and not their number, but where the shares are of equal weight it fails a hub when the count n satisfies

```
    n < 0.98 L - 5.5 sqrt(L)
```

Setting n to its expectation, the hub is caught when

```
    q > 0.02 + 5.5 / sqrt(L)
```

| Hub-shares expected, L | Dilution caught above |
| --- | --- |
| 100 | 57% |
| 1,000 | 19% |
| 10,000 | 7.5% |
| 100,000 | 3.7% |

A hub with a tenth of a federation's hashrate finds about 12,000 shares in a window. The bound is loose for a small hub and tightens with the square root of its work toward a margin of one fiftieth. Below 32 expected shares there is too little work to judge.

The expectation is summed between each pair of successive committed snapshots by intersecting the score-derived bracket with the committed work clock of section 2, so work-weighted decay tightens the credited-work bound without loosening under high share rates.

This remains the weakest of the rules. The split is allowed two parts in a hundred on a day's work and one in two hundred on a month's, and delivery to another pool five in a hundred and a margin for chance. The other rules do not depend on chance.

## 12. Conclusion

We have proposed a system for pooled mining without relying on trust in an operator. We started with the usual framework of shares credited by a server, which gives an even income but leaves the miner unable to check the server's count or to refuse its choice of block. To solve this, we proposed signed receipts for every share and a ledger committed into each job before the work is done, so that the accounts which divide a reward are fixed by the proof-of-work that earns it. Hubs carrying such ledgers join a chain of shares that dictates every coinbase, so that a block found by one is divided among the miners of all, the larger of them paid directly, and no hub can alter the division. A miner verifies its hub from its own machine against the share chain and the Bitcoin chain, and a hub that cheats will in most cases supply the signatures that convict it. The federation is robust in its lack of a centre. Hubs build their own blocks and need not be identified or approved. They can leave and rejoin at will, and a miner can leave a hub with its receipts in hand. It can also begin small. While its blocks are rare, a hub sells part of its miners' work to an existing pool on terms they can check, and the part sold falls by a public rule until the federation carries its miners alone. Each hub that joins is one more node choosing transactions for itself, and the hashrate it brings makes the blocks of all more frequent. Custody is not abolished for the smallest miners, but it is bounded and visible, and the part of it that comes of selling work to other pools ends with that path. Any miner who wants the rest of its independence can have it by running a hub.

## References

[1] S. Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System," https://bitcoin.org/bitcoin.pdf, 2008.

[2] M. Rosenfeld, "Analysis of Bitcoin Pooled Mining Reward Systems," arXiv:1112.4980, 2011.

[3] F. Voight, "p2pool: Decentralized, DoS-resistant, Hop-Proof pool," bitcointalk.org, 2011.

[4] P2Poolv2, https://github.com/p2poolv2/p2poolv2.

[5] Stratum V2 protocol specification, https://github.com/stratum-mining/sv2-spec.

[6] P. Wuille, J. Nick, T. Ruffing, "BIP 340: Schnorr Signatures for secp256k1," 2020.

[7] R.C. Merkle, "Protocols for public key cryptosystems," In Proc. 1980 Symposium on Security and Privacy, IEEE Computer Society, pages 122-134, April 1980.

[8] freetrader, J. Toomim, C. Culianu, M.B. Lundeberg, "ASERT Difficulty Adjustment Algorithm (aserti3-2d)," Bitcoin Cash upgrade specification, 2020.

[9] D. Chaum, "Blind signatures for untraceable payments," In Advances in Cryptology: Proceedings of Crypto 82, Plenum Press, pages 199-203, 1983.

[10] Cashu protocol specifications (NUTs), https://github.com/cashubtc/nuts.
