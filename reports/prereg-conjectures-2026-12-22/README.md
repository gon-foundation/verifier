# Pilot: preregistration of open biological hypotheses (22 December 2026)

Four open hypotheses from the Claude Conjectures catalogue (https://conjectures.claude.com) are fixed before any lab has reported a result on them. A later result can name the registration, and anyone can check that the hypothesis it tested is the one fixed here, unchanged, at a stated time.

This addresses open question 3 of the biology design note ([docs/bio-profile.md](../../docs/bio-profile.md)): hash and time-stamp the hypothesis before the data exist. It is a test of the method, not a judgement of the hypotheses.

## The four hypotheses

| Conjecture | Statement (title of the page) | Earliest archived copy |
|---|---|---|
| [290](https://conjectures.claude.com/genome-gazing/290) | Public samples of the mouse cancer line MC38 may derive from at least four unrelated tumors | 20 Dec 2026 |
| [26](https://conjectures.claude.com/genome-gazing/26) | Human cells may religate and translate mRNAs cleaved by the antiviral enzyme RNase L | 17 Dec 2026 |
| [144](https://conjectures.claude.com/genome-gazing/144) | Intronless human HSP70 mRNAs may be trans-spliced onto transcripts of hundreds of distant genes | 22 Dec 2026 |
| [322](https://conjectures.claude.com/genome-gazing/322) | The cytokinesis protein MITD1 may promote motif-specific mRNA excision events in human cells | 22 Dec 2026 |

They were chosen because they concern cancer cell lines or human cells, the material of the RP:CB pilot ([reports/bio-pilot-rpcb-2026-12-22](../bio-pilot-rpcb-2026-12-22/)). Conjecture 290 is itself a question of reproducibility: if one cell line name covers several unrelated tumours, results obtained "in MC38" are not comparable across labs.

## Method

1. **The text.** Each page is taken from its earliest copy in the Internet Archive with status 200, byte for byte in the raw form the archive serves (`.../web/<time>id_/<url>`). The sha256 of those bytes identifies the text. The live page may change; the archived copy does not.
2. **The list.** [`manifest.json`](manifest.json) lists the four registrations (URL, title, archive URL and time, size, sha256) as canonical JSON.
3. **The time.** [`manifest.tsr`](manifest.tsr) is an RFC 3161 time-stamp token over `manifest.json` from FreeTSA, an outside Time-Stamp Authority. Its certificates are in [`tsa/`](tsa/) (sha256 `cacert.pem` 2151b611…e044438, `tsa.crt` 8bfb0305…a13467). Time in the token: **22 Dec 2026 22:03:20 GMT**.

sha256 of `manifest.json`: `e514ef8e482e2b137c42c1ad5c45230b65d6c68c323c365edfd42bb1ff1e6ded`, the value the token signs.

## Check it

```bash
python tools/prereg_conjectures.py verify
```

It downloads each archived copy again, compares its sha256 with the manifest, and checks the time-stamp with openssl against the certificates in `tsa/`. Expected output: four lines "archived copy matches" and "time-stamp over manifest.json: OK".

## How a later result uses it

A lab that tests one of these hypotheses gives its result as a Record whose `integrity_hash` is the registration's sha256. A future profile member could require such a registration (not implemented); the order is visible: archived copy, then time-stamp, then result.

## Limits

- The catalogue does not sign its pages. The archive copy and the time-stamp show that the text existed at that time, not who wrote it.
- The Internet Archive and FreeTSA are outside services. If the archive copy disappears, the sha256 still identifies the text, but a checker needs another copy of the same bytes.
- The catalogue opened on 17 December 2026; the earliest copies of 290, 144 and 322 are later. The registration fixes the text as archived, not as first published.
- Review of grant applications in the programme starts in the first week of January 2027. The registration does not by itself show that no result existed before it.
