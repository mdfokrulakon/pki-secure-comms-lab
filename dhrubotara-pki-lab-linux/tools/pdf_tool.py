#!/usr/bin/env python3
"""Sign and verify laboratory report PDFs (CR8). Uses pyHanko (PAdES-style CMS signature).
  make   <out.pdf> <patient-id> <result-text>          create a synthetic report PDF (uncompressed)
  sign   <in.pdf> <out.pdf> <cert.pem> <key.pem> <issuing.crt> <signer-name>
  verify <signed.pdf> <root.crt> <issuing.crt> <crl-bundle.pem>   exit 0 only if GENUINE
Verification is offline: trust root + issuing CA, local CRLs, hard-fail on missing revocation data,
key usage must include nonRepudiation and EKU must include documentSigning (1.3.6.1.5.5.7.3.36)."""
import sys, re, logging
logging.disable(logging.CRITICAL)   # keep output clean; the verdict lines below are the evidence
from datetime import datetime, timezone

def make(out, pid, result):
    from reportlab.pdfgen import canvas
    c = canvas.Canvas(out, pageCompression=0)
    c.setFont("Helvetica-Bold", 14); c.drawString(72, 780, "Dhrubotara Diagnostics Ltd (LAB REPLICA - SYNTHETIC DATA)")
    c.setFont("Helvetica", 11)
    c.drawString(72, 750, f"Patient ID: {pid}"); c.drawString(72, 730, f"Test: Pre-employment medical screen")
    c.drawString(72, 710, f"Result: {result}"); c.drawString(72, 690, "Approved by: pathologist (digital signature below)")
    c.save()

def sign(inp, out, cert, key, issuing, name):
    from pyhanko.sign import signers, fields
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko_certvalidator.registry import SimpleCertificateStore
    from asn1crypto import pem, x509
    def load(p):
        return x509.Certificate.load(pem.unarmor(open(p,'rb').read())[2])
    signer = signers.SimpleSigner.load(key, cert, ca_chain_files=(issuing,), key_passphrase=None)
    with open(inp, 'rb') as f:
        w = IncrementalPdfFileWriter(f)
        fields.append_signature_field(w, fields.SigFieldSpec('Signature1', box=(72, 560, 400, 640)))
        meta = signers.PdfSignatureMetadata(field_name='Signature1', name=name, reason='Laboratory report approval',
                                            location='Dhrubotara Central Laboratory (lab replica)')
        with open(out, 'wb') as o:
            signers.sign_pdf(w, meta, signer=signer, output=o)

def verify(path, root, issuing, crlfile):
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    try:
        from pyhanko.sign.validation import KeyUsageConstraints
    except ImportError:
        from pyhanko.sign.general import KeyUsageConstraints
    from pyhanko_certvalidator import ValidationContext
    from asn1crypto import pem, x509, crl as acrl
    def certs(p):
        return [x509.Certificate.load(d) for t,_,d in pem.unarmor(open(p,'rb').read(), multiple=True)]
    crls = [acrl.CertificateList.load(d) for t,_,d in pem.unarmor(open(crlfile,'rb').read(), multiple=True)]
    vc = ValidationContext(trust_roots=certs(root), other_certs=certs(issuing), crls=crls,
                           allow_fetching=False, revocation_mode='hard-fail')
    kuc = KeyUsageConstraints(key_usage={'non_repudiation'}, extd_key_usage={'1.3.6.1.5.5.7.3.36'})
    with open(path, 'rb') as f:
        r = PdfFileReader(f)
        if not r.embedded_signatures:
            print("INVALID: no signature found"); return 2
        s = r.embedded_signatures[0]
        try:
            st = validate_pdf_signature(s, signer_validation_context=vc, key_usage_settings=kuc)
        except Exception as e:
            print(f"INVALID: validation error: {type(e).__name__}: {str(e)[:200]}"); return 3
        subj = s.signer_cert.subject.human_friendly
        ok = st.intact and st.valid and st.trusted and not st.revoked
        print(f"signer: {subj}")
        print(f"intact(not modified)={st.intact} valid={st.valid} trusted_chain={st.trusted} revoked={st.revoked}")
        if st.revoked: print("FLAGGED: signing certificate has been REVOKED - do not rely on this report")
        elif not st.intact or not st.valid: print("INVALID: document was modified after signing or signature is broken")
        elif not st.trusted: print("INVALID: signer not trusted by the Dhrubotara chain (or wrong key usage)")
        else: print("GENUINE: report is unmodified and signed by a Dhrubotara pathologist certificate")
        return 0 if ok else 1

if __name__ == '__main__':
    cmd, a = sys.argv[1], sys.argv[2:]
    if cmd == 'make': make(*a)
    elif cmd == 'sign': sign(*a)
    elif cmd == 'verify': sys.exit(verify(*a))
    else: print(__doc__); sys.exit(2)
