# Tender sample PDFs (delta #28)

Synthetic, tender-shaped **unsigned** inputs for `SealPDF`, standing in for the Tender Service renderer until it produces real output (the Tender Service is still in development). Created 2026-12-11. **Not real tender documents.**

| File | Cross-reference | Object streams | `/ID` | Pages | SHA-256 |
|---|---|---|---|---|---|
| `tender-sample-classic.pdf` | classic table | none | present | 5 (A4) | `0fb4d845a36c1446d9b2eab332fa38a31194ab08e354d2edadd6667f47c2d86e` |
| `tender-sample-objstm.pdf` | xref stream | yes (`/ObjStm`) | present | 5 (A4) | `3fbeefdda38a3f3c4689f02cbf4d49ec82f21904efb35fc6cf7fb377d54288cd` |

Content: approval record with opaque UUIDs only (tenant, tender, deliverable, department, approver; LLD §15.2), a 45-row schedule table spanning pages, and a last page whose mark rectangle (200 × 70 pt at 360, 36; SL-INV-7) is empty (checked by rasterising). `*-objects.txt` list the cross-reference entries and trailer.

## How to use them (LLD rev 1.10, §7.5.4 rule 2)

1. Seal both through `SealPDF` with the `sealtest` fakes; both must produce a valid B-T signed revision and pass §8.2 step 9.
2. Re-run the SL-R-1 harness (`test/contract/spike/sl-r-1/`) with **each** signed output as the EU DSS input, and commit the B-LT outputs as `eudss-augmented-classic.pdf` and `eudss-augmented-objstm.pdf` with object listings. This shows what EU DSS 6.5.1 appends when the signed revision uses xref streams, and whether it keeps an existing `/ID`.
3. Both augmented outputs must pass §7.5.4 and `VerifyPDF`. The checker resolves objects of the signed revision (including the previous catalog inside an object stream) through the PDF reader; it stays strict, byte-level, on the appended update.

## Regenerating

Python 3 with ReportLab 5.0.1, then qpdf:

```sh
python3 tender-sample-gen.py      # writes tender-sample-classic.pdf (ReportLab, invariant mode)
qpdf --object-streams=generate --compress-streams=y --deterministic-id \
     tender-sample-classic.pdf tender-sample-objstm.pdf
```

The generator script is reproduced below so the fixtures can be rebuilt without this conversation.

```python
import uuid, datetime
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from reportlab.lib.units import mm

# Fixed, opaque identifiers only (LLD §15.2): no personal names, e-mails or free text about people.
TENANT = "6f1c2a9e-3b7d-4e21-9a55-0c4d8e7f1a23"
TENDER = "b3e9d4c1-7a2f-4f6b-8e0d-5c9a1b2d3e4f"
DELIV  = "2a7c9e1f-4b3d-4c8a-9f6e-1d0b2c3a4e5f"
DEPT   = "d41c8e2b-9f7a-4e3c-b1d6-7a5e9c0f2b48"
APPROVER = "9e2d4c6b-1a3f-4b7e-8c5d-0f9a2e1b3c7d"

ss = getSampleStyleSheet()
H1, H2, B, S = ss["Title"], ss["Heading2"], ss["BodyText"], ss["Italic"]

def footer(c, d):
    c.saveState(); c.setFont("Helvetica", 7)
    c.drawString(20*mm, 10*mm, f"Tender {TENDER} · Deliverable {DELIV} · page {d.page}")
    c.restoreState()

story = [
    Paragraph("Deliverable Approval Record", H1),
    Paragraph("SAMPLE FIXTURE — synthetic tender document for platform-sealing contract tests. Not a real tender.", S),
    Spacer(1, 6*mm),
    Table([["Tenant", TENANT], ["Tender", TENDER], ["Deliverable", DELIV],
           ["Department", DEPT], ["Rendered (UTC)", "2026-12-11T00:00:00Z"]],
          colWidths=[40*mm, 120*mm],
          style=TableStyle([("FONT",(0,0),(-1,-1),"Helvetica",9),("GRID",(0,0),(-1,-1),0.3,colors.grey),
                            ("BACKGROUND",(0,0),(0,-1),colors.whitesmoke)])),
    Spacer(1, 8*mm),
    Paragraph("1. Scope of the deliverable", H2),
]
lorem = ("The supplier shall deliver the items listed in the schedule below in accordance with the technical "
         "specification referenced in the tender, including installation, acceptance testing and documentation. ")
for i in range(6):
    story.append(Paragraph(lorem * 3, B)); story.append(Spacer(1, 3*mm))
story += [PageBreak(), Paragraph("2. Schedule of items", H2)]
rows = [["#", "Item code", "Description", "Qty", "Unit price", "Amount"]]
for i in range(1, 46):
    rows.append([str(i), f"ITM-{1000+i}", f"Line item {i} per specification clause {i%9+1}.{i%5+1}",
                 str(i % 7 + 1), f"{(i*137)%900+100}.00", f"{((i*137)%900+100)*(i%7+1)}.00"])
story.append(Table(rows, repeatRows=1, colWidths=[10*mm, 25*mm, 75*mm, 12*mm, 22*mm, 24*mm],
                   style=TableStyle([("FONT",(0,0),(-1,-1),"Helvetica",8),("FONT",(0,0),(-1,0),"Helvetica-Bold",8),
                                     ("GRID",(0,0),(-1,-1),0.25,colors.grey),("BACKGROUND",(0,0),(-1,0),colors.lightgrey)])))
story += [PageBreak(), Paragraph("3. Approval", H2),
          Paragraph("This deliverable is approved by the approver identified below. The approval is sealed with the "
                    "department's sealing key; the visible mark is placed in the reserved area at the bottom right "
                    "of this page (LLD SL-INV-7: 200 × 70 pt at 360, 36).", B),
          Spacer(1, 6*mm),
          Table([["Approver id", APPROVER], ["Role level", "L3"], ["Decision", "approved"]],
                colWidths=[40*mm, 120*mm],
                style=TableStyle([("FONT",(0,0),(-1,-1),"Helvetica",9),("GRID",(0,0),(-1,-1),0.3,colors.grey)]))]

doc = SimpleDocTemplate("tender-sample-classic.pdf", pagesize=A4, bottomMargin=40*mm,  # keep 360,36 200x70 free
                        title="Deliverable Approval Record (sample)", author="platform-sealing fixtures",
                        subject=f"tender {TENDER}", invariant=1)
doc.build(story, onFirstPage=footer, onLaterPages=footer)
print("ok")
```
