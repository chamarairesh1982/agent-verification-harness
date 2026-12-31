# Contributing

Use an isolated feature branch and a PR. Read the threat model and independent design review. Preserve tests, fixture enrollment, immutable oracle and policy. Never edit fixture manifest to make an unexpected patch pass; intentional fixture change needs independent review, explicit new digest and test replay. Tests must run from a clean checkout; report actual results and limitations. Do not run arbitrary submitted code without a verified sandbox. No auto merge or package release. License recommendation MIT pending owner's explicit selection.
