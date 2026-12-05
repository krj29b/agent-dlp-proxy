# Detector accuracy and transformation fidelity

These scores describe a small synthetic corpus. They do not estimate real-world accuracy.
Layer 4 prose NER is disabled. Prose controls exercise Layers 1 through 3.
Strict matches require identical category and Unicode offsets. Overlap matches require the
same category and a nonempty intersection, with at most one match per span.
Annotations reflect the intended policy winner. Macro averages omit undefined values (—).
The regression set is the correctness gate. Evaluation differences are reported for review.

## Evaluation corpus, revision 1

### default policy

- Clean files changed · 0/10 (0.0%)
- Exact local round trips · 48/48
- Positive fixtures changed and restored exactly · 37/38

#### Strict spans

| Category | Fixtures | Expected spans | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CREDIT_CARD | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| EMAIL_ADDRESS | 2 | 2 | 2 | 1 | 0 | 0.667 | 1.000 | 0.800 |
| IBAN_CODE | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| IP_ADDRESS | 2 | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| LITERAL | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| NIP | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| ORGANIZATION | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PESEL | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PHONE_NUMBER | 2 | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| SECRET | 22 | 22 | 22 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| USERNAME | 4 | 4 | 3 | 0 | 1 | 1.000 | 0.750 | 0.857 |
| Micro | — | — | 37 | 1 | 1 | 0.974 | 0.974 | 0.974 |
| Macro | — | — | — | — | — | 0.970 | 0.977 | 0.969 |

#### Overlapping spans

| Category | Fixtures | Expected spans | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CREDIT_CARD | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| EMAIL_ADDRESS | 2 | 2 | 2 | 1 | 0 | 0.667 | 1.000 | 0.800 |
| IBAN_CODE | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| IP_ADDRESS | 2 | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| LITERAL | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| NIP | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| ORGANIZATION | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PESEL | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PHONE_NUMBER | 2 | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| SECRET | 22 | 22 | 22 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| USERNAME | 4 | 4 | 3 | 0 | 1 | 1.000 | 0.750 | 0.857 |
| Micro | — | — | 37 | 1 | 1 | 0.974 | 0.974 | 0.974 |
| Macro | — | — | — | — | — | 0.970 | 0.977 | 0.969 |

### custom policy

- Clean files changed · 0/0 (—)
- Exact local round trips · 3/3
- Positive fixtures changed and restored exactly · 3/3

#### Strict spans

| Category | Fixtures | Expected spans | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| INTERNAL_DOMAIN | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| POLICY_CONTACT | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PROJECT | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Micro | — | — | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Macro | — | — | — | — | — | 1.000 | 1.000 | 1.000 |

#### Overlapping spans

| Category | Fixtures | Expected spans | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| INTERNAL_DOMAIN | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| POLICY_CONTACT | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PROJECT | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Micro | — | — | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Macro | — | — | — | — | — | 1.000 | 1.000 | 1.000 |

### Fixture differences

- connection-uri
- mixed-case-windows-user

## Regression corpus, revision 4

### default policy

- Clean files changed · 0/11 (0.0%)
- Exact local round trips · 24/24
- Positive fixtures changed and restored exactly · 13/13

#### Strict spans

| Category | Fixtures | Expected spans | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| EMAIL_ADDRESS | 1 | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| IBAN_CODE | 4 | 4 | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| LITERAL | 1 | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| NIP | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PESEL | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PHONE_NUMBER | 3 | 3 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| SECRET | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| USERNAME | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Micro | — | — | 15 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Macro | — | — | — | — | — | 1.000 | 1.000 | 1.000 |

#### Overlapping spans

| Category | Fixtures | Expected spans | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| EMAIL_ADDRESS | 1 | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| IBAN_CODE | 4 | 4 | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| LITERAL | 1 | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| NIP | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PESEL | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PHONE_NUMBER | 3 | 3 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| SECRET | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| USERNAME | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Micro | — | — | 15 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Macro | — | — | — | — | — | 1.000 | 1.000 | 1.000 |

### custom policy

- Clean files changed · 0/1 (0.0%)
- Exact local round trips · 4/4
- Positive fixtures changed and restored exactly · 3/3

#### Strict spans

| Category | Fixtures | Expected spans | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| IP_ADDRESS | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PROJECT | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| SECRET | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Micro | — | — | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Macro | — | — | — | — | — | 1.000 | 1.000 | 1.000 |

#### Overlapping spans

| Category | Fixtures | Expected spans | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| IP_ADDRESS | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PROJECT | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| SECRET | 1 | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Micro | — | — | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Macro | — | — | — | — | — | 1.000 | 1.000 | 1.000 |

### Fixture differences

- None
