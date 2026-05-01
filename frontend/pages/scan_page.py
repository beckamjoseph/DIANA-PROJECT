import streamlit as st

from backend.controllers.scan_controller import run_full_scan, validate_target


def show():
    st.title("Run Scan")
    target = st.text_input("Target domain or IP")

    if st.button("Start Scan"):
        ok, error = validate_target(target)
        if not ok:
            st.error(error)
            return

        progress = st.progress(0)

        def update(amount, message):
            progress.progress(amount)
            st.write(message)

        result = run_full_scan(target.strip(), progress_callback=update)
        st.success("Scan saved.")
        st.write(result)
