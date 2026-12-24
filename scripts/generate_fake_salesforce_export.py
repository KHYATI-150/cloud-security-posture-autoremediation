"""Generates a SYNTHETIC Salesforce-style contact export. No real data."""
import csv
import os
import random

random.seed(7)

FIRST = ["Aoife", "Conor", "Niamh", "Sean", "Ciara", "Liam", "Saoirse", "Darragh",
         "Emma", "Jack", "Priya", "Arjun", "Maria", "Luca", "Anna", "Tomas"]
LAST = ["Murphy", "Kelly", "Walsh", "Byrne", "Ryan", "Doyle", "Shah", "Patel",
        "Rossi", "Novak", "Lennon", "Brennan", "Kavanagh", "Quinn"]
KYC_STATUS = ["Verified", "Pending", "Expired", "Verified", "Verified"]
KYC_DOC = ["Passport", "Driving Licence", "Utility Bill", "National ID"]
SEGMENT = ["Retail", "Premier", "SME"]

out_dir = os.path.join(os.path.dirname(__file__), "out")
os.makedirs(out_dir, exist_ok=True)
path = os.path.join(out_dir, "salesforce_contacts_fake.csv")

with open(path, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["Id", "FirstName", "LastName", "Email", "Phone",
                "FakeIBAN", "KYC_Status", "KYC_DocumentType", "Segment"])
    for i in range(200):
        fn, ln = random.choice(FIRST), random.choice(LAST)
        w.writerow([
            f"003FAKE{i:08d}", fn, ln,
            f"{fn.lower()}.{ln.lower()}{i}@example.com",
            f"+353 1 555 {random.randint(1000, 9999)}",
            f"IE00FAKE{random.randint(10**13, 10**14 - 1)}",
            random.choice(KYC_STATUS), random.choice(KYC_DOC), random.choice(SEGMENT),
        ])

print(f"Wrote {path} (200 synthetic rows)")
