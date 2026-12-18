from __future__ import annotations
import io, json, tempfile, zipfile
from pathlib import PurePosixPath, Path
import streamlit as st
from chainscout import Finding, scan_text, render_html, render_pdf

st.set_page_config(page_title="ChainScout | Solidity Triage", page_icon="🛡️", layout="wide")
st.title("🛡️ ChainScout")
st.caption("Solidity security triage · Early-stage prototype")
st.warning("Not a security audit. Heuristic checks can miss vulnerabilities and produce false positives. A clean result does not prove code is secure.")
st.markdown("Upload Solidity source files or a ZIP containing .sol files. Analysis runs in this app session; this application does not intentionally persist uploaded source.")
uploads = st.file_uploader("Solidity files or project ZIP", type=["sol", "zip"], accept_multiple_files=True)

def collect_files(items):
    found = {}
    total = 0
    for item in items:
        raw = item.getvalue()
        total += len(raw)
        if total > 10_000_000:
            raise ValueError("Combined uploads exceed 10 MB.")
        if item.name.lower().endswith(".sol"):
            if len(raw) > 1_000_000:
                raise ValueError(f"{item.name} exceeds 1 MB.")
            found[PurePosixPath(item.name).name] = raw
        elif item.name.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(io.BytesIO(raw)) as z:
                    for info in z.infolist():
                        p = PurePosixPath(info.filename)
                        if info.is_dir() or p.is_absolute() or ".." in p.parts or p.suffix.lower() != ".sol":
                            continue
                        if info.file_size > 1_000_000:
                            raise ValueError(f"{p.name} exceeds 1 MB.")
                        if info.file_size and info.compress_size and info.file_size / info.compress_size > 1000:
                            raise ValueError("Suspicious ZIP compression ratio.")
                        found[str(p)] = z.read(info)
            except zipfile.BadZipFile as e:
                raise ValueError("Invalid ZIP file.") from e
    if len(found) > 200:
        raise ValueError("Maximum 200 Solidity files per scan.")
    return found

if uploads and st.button("Run security triage", type="primary"):
    try:
        files = collect_files(uploads)
        if not files:
            st.error("No Solidity files found.")
        else:
            findings = []
            for name, raw in sorted(files.items()):
                try:
                    findings.extend(scan_text(raw.decode("utf-8"), name))
                except UnicodeDecodeError:
                    st.warning(f"Skipped non-UTF-8 file: {name}")
            st.session_state["findings"] = [f.__dict__ for f in findings]
            st.session_state["file_count"] = len(files)
    except (ValueError, OSError) as e:
        st.error(str(e))

if "findings" in st.session_state:
    fs = st.session_state["findings"]
    st.subheader("Triage results")
    a, b, c, d = st.columns(4)
    a.metric("Files scanned", st.session_state["file_count"])
    b.metric("Candidates", len(fs))
    c.metric("High", sum(x["severity"] == "high" for x in fs))
    d.metric("Medium", sum(x["severity"] == "medium" for x in fs))
    if fs:
        st.dataframe(fs, use_container_width=True, hide_index=True)
    else:
        st.success("No configured patterns matched. This does not mean the code is secure.")
    findings = [Finding(**x) for x in fs]
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "chainscout-report.html"
        render_html(findings, p)
        st.download_button("Download HTML report", p.read_bytes(), file_name="chainscout-report.html", mime="text/html")
    pdf_buffer = io.BytesIO()
    render_pdf(findings, pdf_buffer, files_scanned=st.session_state["file_count"])
    st.download_button("Download PDF report", pdf_buffer.getvalue(), file_name="chainscout-security-report.pdf", mime="application/pdf")
    st.download_button("Download JSON findings", json.dumps(fs, indent=2), file_name="chainscout-findings.json", mime="application/json")

st.divider()
st.markdown("**Responsible use:** Only scan code you own or are explicitly authorized to review. Use Slither and manual review for deeper analysis.")
st.caption("Independent prototype. No certification, guarantee of security, or guarantee of income.")
