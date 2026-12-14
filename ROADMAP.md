# Roadmap

The plan of appliedzcash.com for contributors is in this file. For how to send a change, read `CONTRIBUTING.md`. For the qualities of a good knowledge base and the steps to get them, read `KNOWLEDGE-BASE.md`.

## Theme

Zcash has no smart contracts. An app can bind data and rules to shielded notes. Then anyone can verify them from chain data. The site shows these patterns, one page for each pattern, with a live demo.

## Plan

| Item | Choice |
|---|---|
| Audience | App builders first. Wallet teams and grant reviewers read the same pages. |
| Brand | Neutral and community. |
| Shape | Four sections. Basics: one explanation for each building block, with its use, mechanism, limits and a demo. A topic can also have a how-to in its own folder. Patterns: one page for each pattern, with the problem, use cases, mechanism, cost, spec, demo and a toy example. #151 splits each pattern into one page for each kind. The explanation stays at the URL of the pattern. A tutorial, a how-to and a reference go in subfolders. A pattern gets only the kinds it has content for. The site map lists the split patterns. Wishlist: designs that need new software. Reference: facts to look up, such as the glossary. Each section has a hub page with its pages in groups by topic. The header has a link to the Basics, Patterns and Wishlist hubs. |
| Status | Each pattern has one status tag: Ready, Draft spec or Experimental. The tag is on the hub, on the home page and in the kicker of each page of the pattern. A pattern stays at its URL in Patterns when its tag changes. Draft spec: a caution at the top of the page names the draft ZIP. Experimental: the warning at the top of the page has the open item and the condition for the removal of the tag. The hub has the meaning of each tag. |
| Examples | Toy examples that are new for the site, for example a timestamp registry or a counter. |
| Demos | One in-browser demo for each Basics topic and each pattern. When a topic has a tutorial, its demo is in the tutorial. A how-to can use a local tool. A wishlist page has no demo. |
| Specs | A spec page shows a ZIP draft after its review. When a `zcash/zips` PR exists, the page links to it. |
| Stack | Plain HTML, one CSS file and vanilla JS modules. Math is in Unicode and code blocks. |
| Demo build | A Rust crate in `demo/`. GitHub Actions builds the WASM and puts it next to the HTML. |
| Hosting | GitHub Pages from this repo. |

## Site map

```
/                                 Home: four doors to the kind hubs, then the section lists
/basics/                          Basics hub: Start, Receive payments, Transactions
/basics/start-here/               Start here: the first tutorial, a payment in a demo shop (#149)
/basics/smart-contracts/          Smart contracts on Zcash: contract tasks and the Zcash pattern for each
/basics/concepts/                 Concepts: notes, pools, actions, memos, keys, addresses
/basics/shop-payment/             Shop payments: explanation
/basics/shop-payment/tutorial/    Follow an order through an offline shop
/basics/shop-payment/reference/   Confirmations, expiry, block limits and limits
/basics/payment-links/            Payment links: explanation
/basics/payment-links/tutorial/   Make a payment link for a shop order
/basics/payment-links/how-to/     Write a payment link on your server
/basics/payment-links/reference/  URI format and limits
/basics/address-per-customer/     Address per customer: explanation
/basics/address-per-customer/tutorial/  Make an address for each customer of a demo shop
/basics/address-per-customer/reference/  Diversifier, limits and spec
/basics/watch-only-keys/          Watch-only keys: explanation
/basics/watch-only-keys/tutorial/  Derive the keys of a demo shop
/basics/watch-only-keys/reference/  Key prefixes, limits and spec
/basics/transaction-ids/          Transaction IDs: explanation
/basics/transaction-ids/tutorial/  Find which fields change the txid
/basics/transaction-ids/how-to/   Check a transaction parser for NU8
/basics/transaction-ids/reference/  Limits, tests of the demo and spec
/patterns/                        Patterns hub: Records, Payments and orders, Login and roles, Transaction shape, Status
/patterns/bound-notes/            Bound notes: explanation
/patterns/bound-notes/tutorial/   Make a timestamp registry: the demo as steps
/patterns/bound-notes/how-to/     Calculate the rseed of a bound note
/patterns/bound-notes/reference/  Encoding, cost and spec
/patterns/polite-actions/         Polite actions: explanation
/patterns/polite-actions/tutorial/  Compare the scan cost of two app designs
/patterns/polite-actions/reference/  Action size, calculator, cost and spec
/patterns/wallet-native-orders/   Wallet-native orders: explanation
/patterns/wallet-native-orders/tutorial/  Write an order for a toy poll
/patterns/wallet-native-orders/reference/  Order memo, status codes, cost and limits
/patterns/action-pairing/         Canonical action pairing: explanation
/patterns/action-pairing/tutorial/  Rebuild a bundle with the same note commitments
/patterns/action-pairing/reference/  Formulas, cost, limits and spec
/patterns/threshold-keys/         Threshold keys: explanation
/patterns/threshold-keys/tutorial/  Sign for a deed with an owner and a guard group
/patterns/threshold-keys/reference/  Cost, limits and spec
/patterns/log-in-with-zcash/      Log in with Zcash: explanation
/patterns/log-in-with-zcash/tutorial/  Log in to a toy app with a code
/patterns/log-in-with-zcash/how-to/  Check a login code on the app server
/patterns/log-in-with-zcash/reference/  Login memo, code, cost and limits
/patterns/verified-address/       Verified address: explanation
/patterns/verified-address/tutorial/  Keep a directory of verified addresses
/patterns/verified-address/how-to/  Calculate the claim and the rseed of a record
/patterns/verified-address/reference/  Record format, cost and limits
/patterns/memo-stones/            Memo stones: explanation
/patterns/memo-stones/tutorial/   Put a research claim in a record and examine its receipt
/patterns/memo-stones/how-to/     Check a receipt against a record
/patterns/memo-stones/reference/  Memo, record, receipt, cost and limits
/patterns/batch-payouts/          Batch payouts: explanation
/patterns/batch-payouts/tutorial/  Pay a grant round in one transaction
/patterns/batch-payouts/reference/  URI, cost, wallet support and limits
/patterns/offline-signing/        Offline signing: explanation
/patterns/offline-signing/tutorial/   Tutorial: follow a PCZT through five stages
/patterns/offline-signing/how-to/   Sign a transparent PCZT with a Trezor (experimental)
/patterns/offline-signing/reference/  PCZT roles, cost, limits and spec
/specs/<name>/                    ZIP drafts after review, one for each pattern
/wishlist/                        Wishlist hub: Wallet functions, Protocol changes
/wishlist/signature-login/        Wishlist page 1: log in with a wallet key
/wishlist/omr/                    Wishlist page 2: a static address with OMR
/wishlist/presigned-transactions/ Presigned transactions: explanation (draft ZIP)
/wishlist/presigned-transactions/reference/  Necessary changes and parts of a spec
/wishlist/spending-conditions/    Wishlist page 4: shielded spending conditions
/wishlist/payment-disclosure/     Wishlist page 5: prove a payment to a third party
/reference/                       Reference hub: Terms, Build, then every reference page of a topic (tools/kind_hubs.py)
/tutorials/                       Kind hub: every tutorial (tools/kind_hubs.py)
/how-to/                          Kind hub: every how-to guide (tools/kind_hubs.py)
/explanation/                     Kind hub: every explanation (tools/kind_hubs.py)
/search/                          Search: each section of each page, from search.json (tools/site_index.py)
/reference/glossary/              Glossary: the terms of the site, from Concepts
/reference/tools/                 Developer tools: nodes, wallets, libraries, faucet (from Start here)
/reference/network-status/        Network status: pools, upgrades and node software, with dates (from Start here)
/plan/                            Plan your app: a plan prompt with llms-brief.txt, then a check prompt with the cited pages of llms-full.txt
/llms.txt   /llms-brief.txt   /llms-full.txt   Machine indexes: page summaries, short pages, full pages
```

## Repo layout

```
index.html
basics/index.html   patterns/index.html   wishlist/index.html   (hubs)
basics/<name>/index.html
basics/<name>/how-to/index.html  (optional how-to)
patterns/<name>/index.html
patterns/<name>/<kind>/index.html  (tutorial, how-to or reference, #151)
wishlist/<name>/index.html
styles/main.css
scripts/            site JS modules, demo loaders
demo/               Rust crate, one module for each demo, built to WASM in CI
tools/              checks and generators that CI runs
.github/workflows/  demo build, Pages deploy, PR previews
```

## Add a page

1. Copy the header, the footer and the head links of a page in the same section. `tools/check_chrome.py` examines them in CI.
2. Add the page to its list on the home page. `tools/site_index.py` uses that list for `sitemap.xml`, `llms.txt`, `llms-brief.txt`, `llms-full.txt` and the page order. Also add the page to a group on the hub of its section. If no group fits, add a group.
3. Run `tools/og_cards.py` one time. It makes the social card of the page in `images/og/`.
4. Give the pattern a status tag (Ready, Draft spec or Experimental) on the home page, on the hub and in the kicker of each of its pages. For a Draft spec pattern, name the draft in a caution at the top of the page. For an Experimental pattern, write the open item in the warning at the top of the page. Then write the condition for the removal of the tag.
5. If you add a top-level folder, add it to the `cp` line in `.github/workflows/pages.yml`.
6. For a page in the folder of a topic, add `<meta name="doc-kind">`, the breadcrumbs and the topic tabs. Copy them from a page of Bound notes. Add the tab to each other page of the topic. `tools/check_chrome.py` examines the kind and the tabs.
7. Run `tools/kind_hubs.py`. It adds the page to the hub of its kind: `/tutorials/`, `/how-to/`, `/reference/` or `/explanation/`. The deploy step also runs it.

## Writing rules

All site text is in ASD-STE100 Simplified Technical English. The rules are in `.github/copilot-instructions.md`. In short:

- Write short sentences in the active voice, with one idea in each sentence.
- Do not use em-dashes. Do not explain a thing by what it is not.
- The subject of an action verb is a person or running software: a wallet, a node, an app, a server, a builder, the demo.
- A thing (a note, a key, a memo, a ZIP, the chain) has a state verb or the passive voice.

## Ideas

- More wishlist pages: ZIP 68, ZIP 231 memo bundles, ZSAs, and what each one makes possible.
- Testnet demos that read and verify only: the wallet of the visitor pays, and the page scans with a published viewing key.
- A link from each spec page to its `zcash/zips` PR, when the PR exists.

Breadcrumbs, a Vale check and other steps for the quality of the site are in `KNOWLEDGE-BASE.md`.

To propose a pattern or an idea, open an issue.
