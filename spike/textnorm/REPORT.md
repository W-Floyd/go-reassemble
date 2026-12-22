# Plain-text normalization (JSON, XML, any formatter)

Can a text file be split into a canonical, readable view and a residue that rebuild it byte
for byte, and does that delta better than the file?

`go run ./spike/textnorm check FILE...`, `view FILE`, `delta OLD NEW`, `history REPO PATH`.
JSON and XML are tokenized leniently (any bytes split; invalid input only reads worse): the
view is the tokens laid out one way (2-space indent, a member or element per line, text on its
element's line). The residue is the layout that fits the file best (newline, indent unit, space
after `:`; or none, minified), then a byte per gap between tokens: that layout's gap, none, or
the gap as written. `-fmt 'CMD'` takes any formatter instead (`yq -P`, `prettier --parser
yaml`), the residue then an hdiffpatch patch from its output to the file.

## Exactness

All 808 files checked (Linux and comaps JSON/XML/SVG, a 1.6 MB minified JSON, a 930 KB
package-lock) rebuild exact. Residue compressed: 60-130 bytes for machine-written files,
2-6 KB for hand-aligned ones (qapi, libqmi). 30-100 MB/s, untuned.

## Deltas (hdiffpatch, 30 revisions from git, summed)

Raw delta against view delta + residue delta; a residue unchanged between versions costs 0.

| file | as is | all minified | layout changes once | that version alone |
|---|---|---|---|---|
| hls.js package-lock.json | 0.99x | 0.99x | 2.54x | 45,865 -> 482 |
| serviceproviders.xml | 0.73x | 0.77x | 4.35x | 26,005 -> 372 |
| qapi/block-core.json | 0.74x | 0.88x | 2.71x | 21,270 -> 120 |
| qmi-service-nas.json | 0.70x | 0.75x | 1.27x | 6,569 -> 218 |
| comaps strings.xml | 0.78x | 0.80x | 1.06x | 1,665 -> 125 |
| ModemManager1.Modem.xml | 0.94x | 0.95x | 0.98x | 385 -> 95 |
| another package-lock.json | 1.00x | 0.93x | 1.01x | 29,947 -> 315 |

"Layout changes once": from the middle revision on, the file is minified (shown) or
tab-indented (within 10% of it).

With `-fmt 'prettier --parser yaml'`: esphome test1.yaml 0.75x, a device-config YAML 0.76x,
pnpm-lock.yaml **0.29x** (residue patch 80 KB against a 33 KB raw delta).

## Findings

- **hdiffpatch does not need the layout normalized.** Minified files delta as well as pretty
  ones (often better: fewer bytes per change), so steady-state the split only costs: a second
  stream for whitespace, 0.7-1.0x. Hand-laid-out files pay most: their new lines' whitespace
  is information either way, and costs more apart from the text.
- **It wins only where the layout itself changes** between versions (a writer switches
  serializer, indent, minification): that version deltas 4-180x smaller, the rest as before.
  How often that happens in real archives is unmeasured; the git corpora here never do it.
- **A patch residue does not delta.** An external formatter is generic, but a patch from its
  output to the file is position-bound and re-encodes every version (pnpm-lock 0.29x). A
  format worth compacting needs a token codec as JSON and XML have; YAML's is harder
  (indentation is syntax, block scalars, flow style).
- **As a view it is free and works now**: no exactness is needed for Emitter.View, so an
  analyzer can emit the pretty view of a minified JSON/XML (or any formatter's output) for
  browse and `rg --pre`, without a recipe or residue.

## Next

- A Viewer for JSON/XML (view only), sniffing minified or single-line files where it helps.
- As a Compact recipe (op over view + residue), only gated on a layout change: propose it
  when a file's best style differs from its base's, else leave the file whole.
- Measure layout churn on real archives' text members before building the op.
