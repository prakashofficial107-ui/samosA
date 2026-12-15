
import streamlit as st
from modules.report_generator import generate_pdf_report
from modules.recon import run_recon
from modules.vulnerability_scanner import analyze_recon_results
from modules.ai_analyzer import explain_vulnerability
from database.db import (
    initialize_database,
    add_target,
    get_targets,
    delete_target,
    save_scan,
    get_scans,
    get_scan_by_id,
    save_vulnerability_findings,
    get_vulnerability_findings,
    save_ai_explanation,
    get_ai_explanation
)

# Initialize database
initialize_database()

# Page configuration
st.set_page_config(
    page_title="PentestAI",
    page_icon="🧑‍💻",
    layout="wide"
)

# Styling
st.markdown("""
<style>
.stMetric {
    background-color: #7393A7;
    padding: 15px;
    border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)

# Sidebar
st.sidebar.title("🧑‍💻 PentestAI")
st.sidebar.caption("AI-Powered Security Assessment")

page = st.sidebar.radio(
    "NAVIGATION",
    [
    "Dashboard",
    "New Scan",
    "Reconnaissance",
    "Scan History",
    "Vulnerabilities",
    "Reports",
    "About"
]
)

st.sidebar.divider()
st.sidebar.caption("PentestAI v1.0")

# Retrieve saved targets
targets = get_targets()

# Dashboard
if page == "Dashboard":

    st.title("🕵️‍♂️ Security Dashboard")
    st.caption("Authorized Security Assessment Platform")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Scans", "0")
    col2.metric("Registered Targets", len(targets))
    col3.metric("Vulnerabilities", "0")
    col4.metric("Critical Issues", "0")

    st.divider()

    st.subheader("Registered Targets")

    if targets:
        for target in targets:
            st.write(f"🌐 {target['url']}")
    else:
        st.info("No targets registered yet.")

    st.success("PentestAI database connected successfully.")

# New Scan / Target Manager
elif page == "New Scan":

    st.title("🎯 Target Manager")
    st.caption("Register websites you own or have permission to assess.")

    st.subheader("Register New Target")

    with st.form("target_registration"):

        target_url = st.text_input(
            "Website URL",
            placeholder="https://example.com"
        )

        authorized = st.checkbox(
            "I own this website or have explicit permission to test it."
        )

        submitted = st.form_submit_button(
            "Register Target",
            type="primary"
        )

        if submitted:
            success, message = add_target(
                target_url,
                authorized
            )

            if success:
                st.success(message)
                st.rerun()
            else:
                st.error(message)

    st.divider()

    st.subheader("Saved Targets")

    targets = get_targets()

    if targets:

        for target in targets:

            col1, col2 = st.columns([4, 1])

            with col1:
                st.markdown(f"**Target #{target['id']}**")
                st.write(target["url"])
                st.caption(
                    f"Registered: {target['created_at']}"
                )

            with col2:
                if st.button(
                    "Delete",
                    key=f"delete_{target['id']}"
                ):
                    if delete_target(target["id"]):
                        st.success("Target deleted.")
                        st.rerun()

            st.divider()

    else:
        st.info("No targets registered yet.")



# Reconnaissance
elif page == "Reconnaissance":
    st.title("🔍 Reconnaissance")

    targets = get_targets()
    authorized_targets = [
        target for target in targets
        if target["authorized"] == 1
    ]

    if not authorized_targets:
        st.warning("No authorized targets found. Register a target first.")
    else:
        target_options = [target["url"] for target in authorized_targets]

        target_url = st.selectbox(
            "Select an authorized target",
            target_options
        )

        if st.button("🚀 Start Reconnaissance", type="primary"):
            try:
                with st.spinner("Collecting website information..."):
                    result = run_recon(target_url)
                    findings = analyze_recon_results(result)
                    result["vulnerabilities"] = findings

                    selected_target_id = next(
                        target["id"] for target in authorized_targets
                        if target["url"] == target_url
                    )

                    scan_id = save_scan(
                        target_id=selected_target_id,
                        target_url=target_url,
                        scan_type="Reconnaissance",
                        results=result
                    )

                    save_vulnerability_findings(scan_id, findings)
                    st.session_state["recon_result"] = result

                st.success(f"Reconnaissance completed! Scan ID: {scan_id}")

            except Exception as error:
                st.error(f"Reconnaissance failed: {error}")

        result = st.session_state.get("recon_result")

        if result and result.get("target") == target_url:
            st.subheader("Reconnaissance Results")
            st.json(result)
# Scan History
elif page == "Scan History":

    st.title("📜 Scan History")
    st.caption("View previously completed security scans.")

    scans = get_scans()

    if not scans:
        st.info("No scans found. Start your first reconnaissance scan.")

    else:
        st.subheader("Previous Scans")

        for scan in scans:

            with st.expander(
                f"Scan #{scan['id']} | {scan['target_url']} | {scan['created_at']}"
            ):

                st.write("**Target:**", scan["target_url"])
                st.write("**Scan Type:**", scan["scan_type"])
                st.write("**Date:**", scan["created_at"])

                if st.button(
                    f"View Results - Scan #{scan['id']}",
                    key=f"view_scan_{scan['id']}"
                ):

                    st.session_state["selected_scan_id"] = scan["id"]

                selected_scan_id = st.session_state.get("selected_scan_id")

                if selected_scan_id == scan["id"]:

                    saved_scan = get_scan_by_id(scan["id"])

                    if saved_scan:
                        st.subheader("📊 Saved Results")
                        st.json(saved_scan["results"])

# Vulnerabilities

elif page == "Vulnerabilities":

    st.title("🛡️ Vulnerability Dashboard")
    st.caption("Security findings identified during your scans.")

    scans = get_scans()

    if not scans:
        st.info("No scan results available. Run reconnaissance first.")

    else:
        selected_scan = st.selectbox(
            "Select Scan",
            scans,
            format_func=lambda scan: (
                f"Scan #{scan['id']} - {scan['target_url']}"
            )
        )

        saved_scan = get_scan_by_id(selected_scan["id"])

        if saved_scan:

            findings = saved_scan["results"].get(
                "vulnerabilities", []
            )

            st.subheader("📊 Security Summary")

            severity_counts = {
                "Critical": 0,
                "High": 0,
                "Medium": 0,
                "Low": 0,
                "Informational": 0
            }

            for finding in findings:
                severity = finding["severity"]

                if severity in severity_counts:
                    severity_counts[severity] += 1

            col1, col2, col3 = st.columns(3)

            col1.metric("Total Findings", len(findings))
            col2.metric("High Risk", severity_counts["High"])
            col3.metric("Medium Risk", severity_counts["Medium"])

            st.divider()
            st.subheader("🔍 Detected Findings")

            if not findings:
                st.success("No findings detected by these checks.")

            for index, finding in enumerate(findings):

                with st.expander(
                    f"{finding['title']} ({finding['severity']})"
                ):

                    st.write("**Severity:**", finding["severity"])

                    st.write("**Description:**")
                    st.write(finding["description"])

                    st.write("**Existing Recommendation:**")
                    st.write(finding["recommendation"])

                    st.divider()

                    # AI analysis button
                    
                    if st.button("🤖 Explain with AI", key=f"ai_explain_{selected_scan['id']}_{index}"):

                        saved_explanation = get_ai_explanation(
                            selected_scan["id"],
                            index
                        )

                        if saved_explanation:
                            st.session_state[f"ai_result_{selected_scan['id']}_{index}"] = saved_explanation

                        else:
                            try:
                                with st.spinner("Gemini is analyzing this finding..."):
                                    explanation = explain_vulnerability(finding)

                                    if explanation.startswith("AI analysis failed:") or explanation.startswith("Gemini is temporarily"):
                                        st.error(explanation)
                                    else:
                                        save_ai_explanation(
                                            selected_scan["id"],
                                            index,
                                            finding["title"],
                                            explanation
                                        )

                                        st.session_state[f"ai_result_{selected_scan['id']}_{index}"] = explanation
                                        st.success("AI explanation saved successfully!")

                            except Exception as error:
                                st.error(f"AI analysis failed: {error}")

                    ai_result = st.session_state.get(
                        f"ai_result_{selected_scan['id']}_{index}"
                    )

                    if ai_result:
                        st.markdown("### 🤖 Gemini AI Analysis")
                        st.markdown(ai_result)
                                            
                                        


                    
                    # Display saved AI explanation
                    ai_result = st.session_state.get(
                        f"ai_result_{selected_scan['id']}_{index}"
                    )

                    if ai_result:
                        st.markdown("### 🤖 Gemini AI Analysis")
                        st.markdown(ai_result)

# Reports

elif page == "Reports":
    st.title("📄 Security Assessment Reports")

    scans = get_scans()

    if not scans:
        st.info("No completed scans available. Run reconnaissance first.")

    else:
        scan_options = {
            f"Scan #{scan['id']} - {scan['target_url']}": scan["id"]
            for scan in scans
        }

        selected_label = st.selectbox(
            "Select a scan",
            list(scan_options.keys())
        )

        selected_scan_id = scan_options[selected_label]

        selected_scan = get_scan_by_id(selected_scan_id)

        if selected_scan:
            st.subheader("Selected Scan")
            st.write("**Target:**", selected_scan["target_url"])
            st.write("**Scan ID:**", selected_scan["id"])

            findings = selected_scan["results"].get(
                "vulnerabilities", []
            )

            st.write("**Total Findings:**", len(findings))

            if st.button("📥 Generate PDF Report", type="primary"):
                try:
                    with st.spinner("Generating PDF report..."):

                        ai_explanations = []

                        for index in range(len(findings)):
                            explanation = get_ai_explanation(
                                selected_scan_id,
                                index
                            )
                            ai_explanations.append(explanation)

                        report_path = generate_pdf_report(
                            selected_scan,
                            ai_explanations
                        )

                    st.success("PDF report generated successfully!")

                    with open(report_path, "rb") as pdf_file:
                        st.download_button(
                            label="⬇️ Download PDF Report",
                            data=pdf_file,
                            file_name=f"PentestAI_Report_{selected_scan_id}.pdf",
                            mime="application/pdf"
                        )

                except Exception as error:
                    st.error(f"Report generation failed: {error}")

# About
elif page == "About":

    st.title("About PentestAI")

    st.write("""
    PentestAI is an AI-powered platform for authorized
    web application security assessment.

    Features:
    - Target management
    - Website reconnaissance
    - Security vulnerability detection
    - AI-assisted vulnerability analysis
    - Risk prioritization
    - PDF report generation
    """)
