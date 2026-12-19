# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "reportlab",
#     "openpyxl",
#     "odfpy",
# ]
# ///
"""
Generates 5 sample files with fictional PII data (PL and US)
1. pii_test_data.txt
2. pii_test_data.pdf
3. pii_test_data.xlsx
4. pii_test_data.ods  (OpenDocument spreadsheet / ODF)
5. pii_test_data.odt

Usage:
uvx run generate_pii_files.py
"""

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from openpyxl import Workbook
from odf.opendocument import OpenDocumentText, OpenDocumentSpreadsheet
from odf.text import P
from odf.table import Table, TableRow, TableCell

HEADERS = [
    "Region",
    "Imię i nazwisko / Name",
    "ID (PESEL / SSN)",
    "Dokument / License",
    "Podatkowy (NIP / EIN)",
    "Adres / Address",
    "Telefon / Phone",
    "E-mail",
    "Konto / IBAN / ABA",
    "Karta testowa / Card",
]

ROWS = [
    [
        "PL",
        "Jan Kowalski",
        "85041209876",
        "ABC123456",
        "525-000-10-09",
        "ul. Marszałkowska 142/15, 00-061 Warszawa",
        "+48 501 234 567",
        "jan.kowalski@example.pl",
        "PL61 1090 1014 0000 0712 1981 2874",
        "4532 1234 5678 9010",
    ],
    [
        "PL",
        "Anna Nowak",
        "92072312345",
        "XYZ987654",
        "781-123-45-67",
        "ul. Długa 45/8, 31-147 Kraków",
        "+48 602 987 654",
        "anna.nowak@example.pl",
        "PL27 1140 2004 0000 3002 0135 5387",
        "5500 0000 0000 0004",
    ],
    [
        "US",
        "John Doe",
        "123-45-6789",
        "D1234567 (CA)",
        "12-3456789",
        "742 Evergreen Terrace, Springfield, IL 62704",
        "+1 (555) 234-5678",
        "john.doe@example.com",
        "ABA: 021000021 / Acc: 123456789012",
        "4111 1111 1111 1111",
    ],
    [
        "US",
        "Jane Smith",
        "987-65-4321",
        "A12345678",
        "900-70-0001 (ITIN)",
        "1600 Amphitheatre Pkwy, Mountain View, CA 94043",
        "+1 (650) 555-0199",
        "jane.smith@example.com",
        "ABA: 121000358 / Acc: 987654321098",
        "4242 4242 4242 4242",
    ],
]


def build_lines():
    lines = ["=== PII DATA TEST SET - PL & US ===", ""]
    for row in ROWS:
        for h, val in zip(HEADERS, row):
            lines.append(f"{h}: {val}")
        lines.append("-" * 55)
    return lines


def generate_txt(path="pii_test_data.txt"):
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(build_lines()) + "\n")


def generate_pdf(path="pii_test_data.pdf"):
    c = canvas.Canvas(path, pagesize=A4)
    _, height = A4
    y = height - 40
    c.setFont("Helvetica", 9)
    for line in build_lines():
        if y < 40:
            c.showPage()
            c.setFont("Helvetica", 9)
            y = height - 40
        #
        safe_line = (
            line.replace("ł", "l")
            .replace("Ł", "L")
            .replace("ą", "a")
            .replace("ę", "e")
            .replace("ć", "c")
            .replace("ń", "n")
            .replace("ó", "o")
            .replace("ś", "s")
            .replace("ź", "z")
            .replace("ż", "z")
            .replace("Ś", "S")
            .replace("Ż", "Z")
        )
        c.drawString(40, y, safe_line)
        y -= 14
    c.save()


def generate_xlsx(path="pii_test_data.xlsx"):
    wb = Workbook()
    ws = wb.active
    ws.title = "PII_Test_Data"
    ws.append(HEADERS)
    for row in ROWS:
        ws.append(row)
    wb.save(path)


def generate_odf_spreadsheet(path="pii_test_data.ods"):
    doc = OpenDocumentSpreadsheet()
    table = Table(name="PII_Test_Data")

    for data_row in [HEADERS] + ROWS:
        tr = TableRow()
        for value in data_row:
            tc = TableCell()
            tc.addElement(P(text=str(value)))
            tr.addElement(tc)
        table.addElement(tr)

    doc.spreadsheet.addElement(table)
    doc.save(path)


def generate_odt(path="pii_test_data.odt"):
    doc = OpenDocumentText()
    for line in build_lines():
        doc.text.addElement(P(text=line))
    doc.save(path)


if __name__ == "__main__":
    generate_txt()
    generate_pdf()
    generate_xlsx()
    generate_odf_spreadsheet()
    generate_odt()
    print("Created all PII test files.")
