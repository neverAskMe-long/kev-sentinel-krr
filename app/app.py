"""Streamlit front end for the KEV-Sentinel KG-grounded assistant.  Run:  streamlit run app/app.py"""
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kg_qa  # noqa: E402

st.set_page_config(page_title="KEV-Sentinel", layout="wide")
st.title("KEV-Sentinel: ask the knowledge graph")
st.caption("Question → SPARQL over the knowledge graph → retrieved facts → LLM answer written only from those facts.")

with st.sidebar:
    st.subheader("Settings in use")
    st.write(f"Backend: **{kg_qa.BACKEND()}**")
    if kg_qa.BACKEND() == "graphdb":
        st.write(kg_qa.GRAPHDB_URL())
    st.write(f"LLM: **{kg_qa.GROQ_MODEL()}**")
    st.write("API key set: **" + ("yes" if kg_qa.GROQ_API_KEY() else "NO") + "**")

examples = [
    "Which Cisco vulnerabilities involve weaknesses under CWE-284?",
    "Show vulnerabilities with weakness CWE-78, the affected products and their due dates.",
    "How many vulnerabilities are linked to ransomware campaigns?",
    "Which vendors have the most exploited vulnerabilities added in 2025?",
    "What is the capital of France?",
]
choice = st.selectbox("Example questions (or type your own below)", [""] + examples)
question = st.text_input("Your question", value=choice)

if st.button("Ask") and question.strip():
    with st.spinner("Retrieving from the knowledge graph..."):
        res = kg_qa.answer_question(question.strip())

    st.subheader("1. Generated SPARQL query")
    st.code(res["sparql"] or "(no query was generated)", language="sparql")

    st.subheader("2. Retrieved graph evidence")
    if res["rows"]:
        label = ("INFERRED knowledge (the query uses terms derived by the reasoner: "
                 + ", ".join(res["inferred_terms"]) + ")") if res["knowledge_type"] == "inferred" \
            else "EXPLICIT knowledge (facts stored directly in the graph)"
        st.info(label)
        st.dataframe(pd.DataFrame(res["rows"], columns=res["columns"]), use_container_width=True)
        st.caption(f"{len(res['rows'])} row(s) returned.")
    else:
        st.warning("No facts retrieved.")

    st.subheader("3. Answer (generated text from the LLM)")
    if res["answer"].startswith("INSUFFICIENT EVIDENCE"):
        st.error(res["answer"])
    else:
        st.success(res["answer"])
    st.caption(f"status: {res['status']}")
