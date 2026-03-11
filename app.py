import os
import re
import json
import logging
from io import BytesIO
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

import bcrypt
import faiss
import numpy as np
import pandas as pd
import streamlit as st
from docx import Document
from dotenv import load_dotenv
from openai import OpenAI
from pypdf import PdfReader
from sentence_transformers import SentenceTransformer

# ---------------------------------
# Environment setup
# ---------------------------------
load_dotenv("creds.env")

# ---------------------------------
# App configuration
# ---------------------------------
st.set_page_config(page_title="Security Review Assistant", layout="wide")
st.title("Security Review Assistant")

SOURCE_FOLDER = "sources"
TOP_K_DOCS = 5
TOP_K_LIBRARY = 3
MAX_ANSWER_CHARS = 500
OPENAI_MODEL = "gpt-4.1-mini"
SUPPORTED_EXTENSIONS = {".xlsx", ".csv", ".docx", ".pdf", ".txt", ".md"}

APP_USERNAME = os.getenv("APP_USERNAME")
APP_PASSWORD_HASH = os.getenv("APP_PASSWORD_HASH")
APP_ADMIN_USERNAME = os.getenv("APP_ADMIN_USERNAME")

LOG_DIR = "logs"
APP_LOG_FILE = os.path.join(LOG_DIR, "app.log")
SECURITY_LOG_FILE = os.path.join(LOG_DIR, "security_audit.log")

os.makedirs(LOG_DIR, exist_ok=True)

client = OpenAI()

# General document chunks
documents = []
doc_sources = []

# Structured answer library rows
answer_library = []

# Debug / visibility
loaded_files = []
skipped_files = []


# ---------------------------------
# Logging
# ---------------------------------
def setup_logger(name, log_file, level=logging.INFO):
    logger = logging.getLogger(name)
    logger.setLevel(level)

    if not logger.handlers:
        handler = RotatingFileHandler(
            log_file,
            maxBytes=1_000_000,
            backupCount=3,
            encoding="utf-8",
        )
        formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    return logger


app_logger = setup_logger("app_logger", APP_LOG_FILE, logging.INFO)
security_logger = setup_logger("security_logger", SECURITY_LOG_FILE, logging.INFO)


def log_security_event(event_type, username="unknown", status="success", details=None):
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "username": username or "unknown",
        "status": status,
        "details": details or {},
    }
    security_logger.info(json.dumps(event))


def write_audit_log(username, action, status="success", details=None):
    log_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "username": username or "unknown",
        "action": action,
        "status": status,
        "details": details or {},
    }
    app_logger.info(f"AUDIT | {json.dumps(log_entry)}")
    log_security_event(action.upper(), username=username, status=status, details=details)


# ---------------------------------
# Security / authentication helpers
# ---------------------------------
def get_user_role(username):
    if username and APP_ADMIN_USERNAME and username == APP_ADMIN_USERNAME:
        return "admin"
    return "analyst"


def login_screen():
    st.subheader("Login Required")

    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Log In")

    if submitted:
        if (
            username == APP_USERNAME
            and APP_PASSWORD_HASH
            and bcrypt.checkpw(password.encode(), APP_PASSWORD_HASH.encode())
        ):
            st.session_state["authenticated"] = True
            st.session_state["username"] = username
            st.session_state["role"] = get_user_role(username)

            app_logger.info(f"User {username} logged in successfully")
            log_security_event("LOGIN_SUCCESS", username=username)
            st.success("Login successful.")
            st.rerun()
        else:
            app_logger.warning(f"Failed login attempt for username: {username}")
            log_security_event(
                "LOGIN_FAILURE",
                username=username,
                status="failed",
                details={"reason": "invalid credentials"},
            )
            st.error("Invalid username or password.")


def logout():
    username = st.session_state.get("username")
    app_logger.info(f"User {username} logged out")
    log_security_event("LOGOUT", username=username)

    for key in list(st.session_state.keys()):
        del st.session_state[key]
    st.rerun()


# ---------------------------------
# Helpers
# ---------------------------------
def safe_text(text):
    if text is None:
        return None
    text = str(text).strip()
    return text if text else None


def truncate_text(text, max_chars=MAX_ANSWER_CHARS):
    text = (text or "").strip()
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 3].rstrip() + "..."


def unique_join(values, sep=" | "):
    seen = []
    for v in values:
        if v not in seen:
            seen.append(v)
    return sep.join(seen)


def normalize_col_name(col_name):
    col_name = str(col_name).strip().lower()
    col_name = re.sub(r"[^a-z0-9]+", " ", col_name).strip()
    return col_name


def is_question_like(text):
    text = safe_text(text)
    if not text:
        return False

    lower = text.lower().strip()

    question_starters = (
        "does ",
        "do ",
        "is ",
        "are ",
        "will ",
        "can ",
        "describe ",
        "please describe ",
        "what ",
        "how ",
        "has ",
        "have ",
        "provide ",
        "explain ",
    )

    return (
        text.endswith("?")
        or lower.startswith("question:")
        or lower.startswith(question_starters)
    )


def find_first_matching_column(columns, candidates):
    normalized_map = {col: normalize_col_name(col) for col in columns}
    for candidate in candidates:
        candidate_norm = normalize_col_name(candidate)
        for original_col, normalized_col in normalized_map.items():
            if normalized_col == candidate_norm:
                return original_col

    for candidate in candidates:
        candidate_norm = normalize_col_name(candidate)
        for original_col, normalized_col in normalized_map.items():
            if candidate_norm in normalized_col:
                return original_col

    return None


def looks_like_answer_library(df):
    cols = list(df.columns)

    question_col = find_first_matching_column(
        cols,
        [
            "question",
            "question text",
            "prompt",
            "security question",
            "questionnaire question",
            "control question",
        ],
    )

    answer_col = find_first_matching_column(
        cols,
        [
            "approved answer",
            "answer",
            "response",
            "standard response",
            "draft answer",
            "recommended answer",
        ],
    )

    return question_col is not None and answer_col is not None


def extract_answer_library_rows(df, file_name, sheet_name):
    cols = list(df.columns)

    question_col = find_first_matching_column(
        cols,
        [
            "question",
            "question text",
            "prompt",
            "security question",
            "questionnaire question",
            "control question",
        ],
    )

    answer_col = find_first_matching_column(
        cols,
        [
            "approved answer",
            "answer",
            "response",
            "standard response",
            "draft answer",
            "recommended answer",
        ],
    )

    topic_col = find_first_matching_column(
        cols,
        ["topic", "domain", "category", "control family", "area"],
    )

    evidence_col = find_first_matching_column(
        cols,
        ["evidence", "reference", "supporting evidence", "source", "citations", "notes"],
    )

    keywords_col = find_first_matching_column(
        cols,
        ["keywords", "question variants", "variants", "tags", "phrases"],
    )

    applicability_col = find_first_matching_column(
        cols,
        ["applicability", "product applicability", "scope", "applies to"],
    )

    rows_added = 0

    for idx, row in df.iterrows():
        question_text = safe_text(row.get(question_col))
        answer_text = safe_text(row.get(answer_col))

        if not question_text or not answer_text:
            continue

        topic_text = safe_text(row.get(topic_col)) if topic_col else ""
        evidence_text = safe_text(row.get(evidence_col)) if evidence_col else ""
        keywords_text = safe_text(row.get(keywords_col)) if keywords_col else ""
        applicability_text = safe_text(row.get(applicability_col)) if applicability_col else ""

        matching_text_parts = [
            f"Question: {question_text}",
            f"Answer: {answer_text}",
        ]

        if topic_text:
            matching_text_parts.append(f"Topic: {topic_text}")
        if keywords_text:
            matching_text_parts.append(f"Keywords: {keywords_text}")
        if applicability_text:
            matching_text_parts.append(f"Applicability: {applicability_text}")

        matching_text = "\n".join(matching_text_parts)

        answer_library.append(
            {
                "question": question_text,
                "answer": answer_text,
                "topic": topic_text or "",
                "evidence": evidence_text or "",
                "keywords": keywords_text or "",
                "applicability": applicability_text or "",
                "matching_text": matching_text,
                "source": f"{file_name} | Sheet: {sheet_name} | Row: {idx + 2}",
            }
        )
        rows_added += 1

    return rows_added


def add_row_level_doc_chunks(df, file_name, sheet_name):
    rows_added = 0

    for idx, row in df.iterrows():
        row_parts = []

        for col in df.columns:
            value = safe_text(row.get(col))
            if value:
                row_parts.append(f"{col}: {value}")

        if row_parts:
            documents.append("\n".join(row_parts))
            doc_sources.append(f"{file_name} | Sheet: {sheet_name} | Row: {idx + 2}")
            rows_added += 1

    return rows_added


def add_column_level_doc_chunks(df, file_name, sheet_name):
    rows_added = 0

    for col in df.columns:
        col_values = [safe_text(x) for x in df[col].dropna()]
        col_values = [x for x in col_values if x]
        if col_values:
            joined_text = "\n".join(col_values[:200])
            documents.append(joined_text)
            doc_sources.append(f"{file_name} | Sheet: {sheet_name} | Column: {col}")
            rows_added += 1

    return rows_added


def get_all_source_files(source_folder):
    all_files = []

    for root, _, files in os.walk(source_folder):
        for file_name in files:
            full_path = os.path.join(root, file_name)
            ext = os.path.splitext(file_name)[1].lower()

            if ext in SUPPORTED_EXTENSIONS:
                all_files.append(full_path)
            else:
                skipped_files.append(
                    (os.path.relpath(full_path, source_folder), f"Unsupported extension: {ext}")
                )

    return all_files


# ---------------------------------
# Source loading
# ---------------------------------
def load_excel_file(path, file_name):
    try:
        sheets = pd.read_excel(path, sheet_name=None)

        total_chunks_before = len(documents)
        total_library_before = len(answer_library)

        for sheet_name, df in sheets.items():
            if df is None or df.empty:
                continue

            df.columns = [str(col) for col in df.columns]

            if looks_like_answer_library(df):
                extract_answer_library_rows(df, file_name, sheet_name)

            add_row_level_doc_chunks(df, file_name, sheet_name)
            add_column_level_doc_chunks(df, file_name, sheet_name)

        chunks_added = len(documents) - total_chunks_before
        library_added = len(answer_library) - total_library_before

        loaded_files.append(f"{file_name} | Excel | chunks={chunks_added}, library_rows={library_added}")
        app_logger.info(f"Loaded Excel source file: {file_name}")

    except Exception as e:
        skipped_files.append((file_name, f"Could not read Excel file: {e}"))
        app_logger.error(f"Could not read Excel file {file_name}: {e}")


def load_csv_file(path, file_name):
    try:
        df = pd.read_csv(path)

        total_chunks_before = len(documents)
        total_library_before = len(answer_library)

        if df is not None and not df.empty:
            df.columns = [str(col) for col in df.columns]

            if looks_like_answer_library(df):
                extract_answer_library_rows(df, file_name, "CSV")

            add_row_level_doc_chunks(df, file_name, "CSV")
            add_column_level_doc_chunks(df, file_name, "CSV")

        chunks_added = len(documents) - total_chunks_before
        library_added = len(answer_library) - total_library_before

        loaded_files.append(f"{file_name} | CSV | chunks={chunks_added}, library_rows={library_added}")
        app_logger.info(f"Loaded CSV source file: {file_name}")

    except Exception as e:
        skipped_files.append((file_name, f"Could not read CSV file: {e}"))
        app_logger.error(f"Could not read CSV file {file_name}: {e}")


def load_docx_file(path, file_name):
    try:
        doc = Document(path)
        paragraph_buffer = []

        for p in doc.paragraphs:
            cleaned = safe_text(p.text)
            if cleaned:
                paragraph_buffer.append(cleaned)

        if paragraph_buffer:
            chunk_size = 8
            chunk_count = 0
            for i in range(0, len(paragraph_buffer), chunk_size):
                chunk = "\n".join(paragraph_buffer[i : i + chunk_size])
                documents.append(chunk)
                doc_sources.append(file_name)
                chunk_count += 1

            loaded_files.append(f"{file_name} | DOCX | chunks={chunk_count}")
            app_logger.info(f"Loaded DOCX source file: {file_name}")
        else:
            skipped_files.append((file_name, "Word file had no readable text"))

    except Exception as e:
        skipped_files.append((file_name, f"Could not read Word file: {e}"))
        app_logger.error(f"Could not read Word file {file_name}: {e}")


def load_pdf_file(path, file_name):
    try:
        reader = PdfReader(path)
        page_count = 0

        for page_num, page in enumerate(reader.pages, start=1):
            text = page.extract_text()
            cleaned = safe_text(text)
            if cleaned:
                documents.append(cleaned)
                doc_sources.append(f"{file_name} | Page: {page_num}")
                page_count += 1

        if page_count > 0:
            loaded_files.append(f"{file_name} | PDF | chunks={page_count}")
            app_logger.info(f"Loaded PDF source file: {file_name}")
        else:
            skipped_files.append((file_name, "PDF had no readable text"))

    except Exception as e:
        skipped_files.append((file_name, f"Could not read PDF file: {e}"))
        app_logger.error(f"Could not read PDF file {file_name}: {e}")


def load_text_file(path, file_name):
    try:
        with open(path, "r", encoding="utf-8") as f:
            text = f.read().strip()

        if text:
            documents.append(text)
            doc_sources.append(file_name)
            loaded_files.append(f"{file_name} | TEXT | chunks=1")
            app_logger.info(f"Loaded text source file: {file_name}")
        else:
            skipped_files.append((file_name, "Text file was empty"))

    except UnicodeDecodeError:
        try:
            with open(path, "r", encoding="latin-1") as f:
                text = f.read().strip()

            if text:
                documents.append(text)
                doc_sources.append(file_name)
                loaded_files.append(f"{file_name} | TEXT | chunks=1")
                app_logger.info(f"Loaded text source file: {file_name}")
            else:
                skipped_files.append((file_name, "Text file was empty"))
        except Exception as e:
            skipped_files.append((file_name, f"Could not read text file: {e}"))
            app_logger.error(f"Could not read text file {file_name}: {e}")

    except Exception as e:
        skipped_files.append((file_name, f"Could not read text file: {e}"))
        app_logger.error(f"Could not read text file {file_name}: {e}")


def load_documents():
    if not os.path.exists(SOURCE_FOLDER):
        st.error(f"The source folder '{SOURCE_FOLDER}' does not exist.")
        app_logger.error(f"Source folder does not exist: {SOURCE_FOLDER}")
        return

    source_files = get_all_source_files(SOURCE_FOLDER)

    if not source_files:
        st.warning(f"No supported files found in '{SOURCE_FOLDER}'.")
        app_logger.warning(f"No supported files found in {SOURCE_FOLDER}")
        return

    for path in source_files:
        file_name = os.path.relpath(path, SOURCE_FOLDER)
        ext = os.path.splitext(path)[1].lower()

        if ext == ".xlsx":
            load_excel_file(path, file_name)
        elif ext == ".csv":
            load_csv_file(path, file_name)
        elif ext == ".docx":
            load_docx_file(path, file_name)
        elif ext == ".pdf":
            load_pdf_file(path, file_name)
        elif ext in {".txt", ".md"}:
            load_text_file(path, file_name)


# ---------------------------------
# Models + indices
# ---------------------------------
@st.cache_resource
def load_embedding_model():
    return SentenceTransformer("all-MiniLM-L6-v2")


@st.cache_resource
def build_doc_index(_documents):
    model = load_embedding_model()
    embeddings = model.encode(_documents)
    embeddings = np.array(embeddings).astype("float32")

    index = faiss.IndexFlatL2(embeddings.shape[1])
    index.add(embeddings)
    return model, index


@st.cache_resource
def build_library_index(_matching_texts):
    model = load_embedding_model()
    embeddings = model.encode(_matching_texts)
    embeddings = np.array(embeddings).astype("float32")

    index = faiss.IndexFlatL2(embeddings.shape[1])
    index.add(embeddings)
    return model, index


# ---------------------------------
# Retrieval
# ---------------------------------
def retrieve_from_library(question, model, library_index, top_k=TOP_K_LIBRARY):
    if not answer_library or library_index is None:
        return []

    q_embed = model.encode([question])
    q_embed = np.array(q_embed).astype("float32")
    _, indices = library_index.search(q_embed, min(top_k, len(answer_library)))

    matches = []
    for i in indices[0]:
        matches.append(answer_library[i])

    return matches


def retrieve_from_docs(question, model, doc_index, top_k=TOP_K_DOCS):
    if not documents or doc_index is None:
        return [], []

    q_embed = model.encode([question])
    q_embed = np.array(q_embed).astype("float32")
    _, indices = doc_index.search(q_embed, min(top_k, len(documents)))

    matched_docs = [documents[i] for i in indices[0]]
    matched_sources = [doc_sources[i] for i in indices[0]]
    return matched_docs, matched_sources


def build_context(question, model, doc_index, library_index):
    library_matches = retrieve_from_library(question, model, library_index)
    matched_docs, matched_doc_sources = retrieve_from_docs(question, model, doc_index)

    context_parts = []
    sources_used = []

    if library_matches:
        context_parts.append("PRIORITIZED APPROVED ANSWER LIBRARY MATCHES:")
        for idx, match in enumerate(library_matches, start=1):
            context_parts.append(
                f"""Match {idx}
Source: {match['source']}
Reference Question: {match['question']}
Approved Answer: {match['answer']}
Topic: {match['topic']}
Evidence: {match['evidence']}
Keywords: {match['keywords']}
Applicability: {match['applicability']}
"""
            )
            sources_used.append(match["source"])

    if matched_docs:
        context_parts.append("SUPPORTING DOCUMENT EXCERPTS:")
        for idx, doc_text in enumerate(matched_docs, start=1):
            context_parts.append(f"Document Match {idx}:\n{doc_text}")
        sources_used.extend(matched_doc_sources)

    return "\n\n".join(context_parts), unique_join(sources_used)


# ---------------------------------
# Answer generation
# ---------------------------------
def generate_answer(question, context):
    response = client.chat.completions.create(
        model=OPENAI_MODEL,
        messages=[
            {
                "role": "system",
                "content": (
                    "You are a cybersecurity compliance expert drafting concise answers for "
                    "security questionnaires. Use the approved answer library matches as the "
                    "highest-priority source when available. Use supporting document excerpts "
                    "only to reinforce or refine the answer. Do not invent facts."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Question: {question}\n\n"
                    f"Context:\n{context}\n\n"
                    "Draft a concise, professional response suitable for a vendor security questionnaire.\n"
                    f"Rules:\n"
                    f"- Maximum {MAX_ANSWER_CHARS} characters\n"
                    "- Prefer approved answer library matches over general document text\n"
                    "- Use only the provided context\n"
                    "- Be direct and professional\n"
                    "- Do not use bullet points\n"
                    "- Do not mention uncertainty unless the context is truly insufficient\n"
                    "- If the context is insufficient, say so briefly and professionally"
                ),
            },
        ],
    )

    answer = response.choices[0].message.content
    return truncate_text(answer, MAX_ANSWER_CHARS)


def answer_question(question, model, doc_index, library_index):
    context, sources_used = build_context(question, model, doc_index, library_index)
    answer = generate_answer(question, context)
    return answer, sources_used


# ---------------------------------
# Word questionnaire helpers
# ---------------------------------
def find_table_question_answer_columns(table):
    if not table.rows:
        return None, None

    first_row_cells = [safe_text(cell.text) or "" for cell in table.rows[0].cells]
    normalized = [normalize_col_name(c) for c in first_row_cells]

    question_candidates = ["question", "question text", "prompt", "requirement", "control question"]
    answer_candidates = ["answer", "response", "reply", "vendor response", "comments"]

    question_idx = None
    answer_idx = None

    for i, col_name in enumerate(normalized):
        if question_idx is None and any(q in col_name for q in question_candidates):
            question_idx = i
        if answer_idx is None and any(a in col_name for a in answer_candidates):
            answer_idx = i

    if question_idx is not None and answer_idx is not None:
        return question_idx, answer_idx

    if len(first_row_cells) >= 2:
        return 0, 1

    return None, None


def fill_word_tables(doc, model, doc_index, library_index):
    filled = 0

    for table in doc.tables:
        question_idx, answer_idx = find_table_question_answer_columns(table)

        if question_idx is None or answer_idx is None:
            continue

        start_row = 1 if len(table.rows) > 1 else 0

        for row in table.rows[start_row:]:
            if len(row.cells) <= max(question_idx, answer_idx):
                continue

            question_text = safe_text(row.cells[question_idx].text)
            existing_answer = safe_text(row.cells[answer_idx].text)

            if not question_text or not is_question_like(question_text):
                continue

            if existing_answer:
                continue

            try:
                answer, _ = answer_question(question_text, model, doc_index, library_index)
                row.cells[answer_idx].text = answer
                filled += 1
            except Exception:
                continue

    return filled


def fill_word_paragraph_questions(doc, model, doc_index, library_index):
    filled = 0
    paragraphs = doc.paragraphs

    for i in range(len(paragraphs) - 1):
        current_text = safe_text(paragraphs[i].text)
        next_text = safe_text(paragraphs[i + 1].text)

        if not current_text or not is_question_like(current_text):
            continue

        if next_text:
            continue

        try:
            answer, _ = answer_question(current_text, model, doc_index, library_index)
            paragraphs[i + 1].text = answer
            filled += 1
        except Exception:
            continue

    return filled


def process_word_questionnaire(uploaded_file, model, doc_index, library_index):
    doc = Document(uploaded_file)

    table_fills = fill_word_tables(doc, model, doc_index, library_index)
    paragraph_fills = fill_word_paragraph_questions(doc, model, doc_index, library_index)

    output = BytesIO()
    doc.save(output)
    output.seek(0)

    return output, table_fills, paragraph_fills


# ---------------------------------
# Authentication gate
# ---------------------------------
if "authenticated" not in st.session_state:
    st.session_state["authenticated"] = False

if not APP_USERNAME or not APP_PASSWORD_HASH:
    st.error("APP_USERNAME and APP_PASSWORD_HASH must be set in creds.env.")
    app_logger.error("Missing APP_USERNAME or APP_PASSWORD_HASH in creds.env")
    st.stop()

if not st.session_state["authenticated"]:
    login_screen()
    st.stop()


# ---------------------------------
# Initial load
# ---------------------------------
load_documents()

if not documents and not answer_library:
    st.warning("No source content found. Add files to the 'sources' folder.")
    app_logger.warning("No source content found after load")
    st.stop()

embedding_model = load_embedding_model()

doc_index = None
library_index = None

if documents:
    _, doc_index = build_doc_index(documents)

if answer_library:
    library_texts = [row["matching_text"] for row in answer_library]
    _, library_index = build_library_index(library_texts)

st.success(
    f"Loaded {len(documents)} document chunks and {len(answer_library)} structured answer-library rows."
)
app_logger.info(
    f"Application loaded successfully for user {st.session_state.get('username')} | "
    f"document_chunks={len(documents)} | answer_library_rows={len(answer_library)}"
)

# ---------------------------------
# Sidebar status
# ---------------------------------
with st.sidebar:
    st.header("User Session")
    st.write(f"Logged in as: {st.session_state.get('username')}")
    st.write(f"Role: {st.session_state.get('role')}")

    if st.button("Log Out"):
        logout()

    st.divider()

    st.header("App Status")
    st.write(f"Document chunks: {len(documents)}")
    st.write(f"Answer-library rows: {len(answer_library)}")
    st.write(f"Loaded files: {len(loaded_files)}")
    st.write(f"Skipped files: {len(skipped_files)}")
    st.write(f"Model: {OPENAI_MODEL}")
    st.write(f"Max answer length: {MAX_ANSWER_CHARS} characters")

    if loaded_files:
        with st.expander("Loaded Files"):
            for item in loaded_files:
                st.write(item)

    if skipped_files:
        with st.expander("Skipped Files"):
            for file_name, reason in skipped_files:
                st.write(f"{file_name} — {reason}")


# ---------------------------------
# Tabs
# ---------------------------------
tab1, tab2, tab3 = st.tabs(
    ["Paste Questions", "Upload Excel Questionnaire", "Upload Word Questionnaire"]
)


# ---------------------------------
# Tab 1: Multiple pasted questions
# ---------------------------------
with tab1:
    query_input = st.text_area(
        "Paste one or more security questionnaire questions (one per line)",
        height=220,
        placeholder=(
            "Does your organization enforce role-based access control?\n"
            "Is data encrypted at rest?\n"
            "Do you perform annual access reviews?"
        ),
    )

    if st.button("Generate Answers"):
        questions = [q.strip() for q in query_input.splitlines() if q.strip()]

        if not questions:
            st.warning("Please enter at least one question.")
        else:
            app_logger.info(
                f"User {st.session_state.get('username')} submitted {len(questions)} pasted questions"
            )
            log_security_event(
                "PASTED_QUESTIONS_GENERATED",
                username=st.session_state.get("username"),
                details={"question_count": len(questions)},
            )
            write_audit_log(
                st.session_state.get("username"),
                "generate_pasted_answers",
                details={"question_count": len(questions)},
            )

            results = []

            with st.spinner("Generating answers..."):
                for question in questions:
                    try:
                        answer, sources_used = answer_question(
                            question,
                            embedding_model,
                            doc_index,
                            library_index,
                        )

                        results.append(
                            {
                                "Question": question,
                                "Draft Answer": answer,
                                "Sources Used": sources_used,
                            }
                        )
                    except Exception as e:
                        app_logger.error(f"Error generating pasted answer for question '{question}': {e}")
                        log_security_event(
                            "PROCESSING_ERROR",
                            username=st.session_state.get("username"),
                            status="failed",
                            details={"message": str(e), "question": question},
                        )
                        write_audit_log(
                            st.session_state.get("username"),
                            "generate_pasted_answers_error",
                            status="failed",
                            details={"question": question, "message": str(e)},
                        )
                        results.append(
                            {
                                "Question": question,
                                "Draft Answer": f"Error generating answer: {e}",
                                "Sources Used": "",
                            }
                        )

            results_df = pd.DataFrame(results)

            st.subheader("Results")
            st.dataframe(results_df, use_container_width=True)

            csv_data = results_df.to_csv(index=False).encode("utf-8")
            st.download_button(
                label="Download Results as CSV",
                data=csv_data,
                file_name="security_review_answers.csv",
                mime="text/csv",
            )


# ---------------------------------
# Tab 2: Excel questionnaire autofill
# ---------------------------------
with tab2:
    st.subheader("Upload an Excel Questionnaire")
    uploaded_file = st.file_uploader("Upload .xlsx file", type=["xlsx"])

    if uploaded_file is not None:
        app_logger.info(
            f"Excel questionnaire uploaded by {st.session_state.get('username')}: {uploaded_file.name}"
        )
        log_security_event(
            "EXCEL_UPLOAD",
            username=st.session_state.get("username"),
            details={"filename": uploaded_file.name},
        )
        write_audit_log(
            st.session_state.get("username"),
            "upload_excel_questionnaire",
            details={"filename": uploaded_file.name},
        )

        try:
            workbook_sheets = pd.read_excel(uploaded_file, sheet_name=None)
            sheet_names = list(workbook_sheets.keys())

            selected_sheet = st.selectbox("Select worksheet", sheet_names)
            df = workbook_sheets[selected_sheet].copy()

            if df.empty:
                st.warning("The selected worksheet is empty.")
            else:
                df.columns = [str(col) for col in df.columns]
                columns = list(df.columns)

                question_column = st.selectbox("Question column", columns)

                default_answer_col = "AI_Draft_Answer"
                default_source_col = "AI_Sources"

                answer_column_name = st.text_input("Answer output column name", value=default_answer_col)
                source_column_name = st.text_input("Source output column name", value=default_source_col)

                only_blank_rows = st.checkbox("Only answer rows where the answer column is blank", value=True)
                include_sources = st.checkbox("Include source column", value=True)

                preview_count = st.number_input("Preview first N rows", min_value=1, max_value=50, value=10, step=1)

                st.write("Preview")
                st.dataframe(df.head(preview_count), use_container_width=True)

                if st.button("Generate Excel Answers"):
                    output_df = df.copy()

                    if answer_column_name not in output_df.columns:
                        output_df[answer_column_name] = ""

                    if include_sources and source_column_name not in output_df.columns:
                        output_df[source_column_name] = ""

                    rows_to_process = []
                    for idx, row in output_df.iterrows():
                        question = safe_text(row.get(question_column))
                        if not question:
                            continue

                        if only_blank_rows:
                            existing_answer = safe_text(row.get(answer_column_name))
                            if existing_answer:
                                continue

                        rows_to_process.append(idx)

                    if not rows_to_process:
                        st.info("No rows matched the criteria for processing.")
                    else:
                        app_logger.info(
                            f"User {st.session_state.get('username')} generated Excel answers "
                            f"for {len(rows_to_process)} rows in {uploaded_file.name}"
                        )
                        log_security_event(
                            "EXCEL_ANSWERS_GENERATED",
                            username=st.session_state.get("username"),
                            details={
                                "filename": uploaded_file.name,
                                "sheet": selected_sheet,
                                "rows_processed": len(rows_to_process),
                            },
                        )
                        write_audit_log(
                            st.session_state.get("username"),
                            "generate_excel_answers",
                            details={
                                "filename": uploaded_file.name,
                                "sheet": selected_sheet,
                                "question_column": question_column,
                                "rows_to_process": len(rows_to_process),
                            },
                        )

                        progress_bar = st.progress(0)
                        status_text = st.empty()

                        for n, idx in enumerate(rows_to_process, start=1):
                            question = safe_text(output_df.at[idx, question_column])

                            try:
                                answer, sources_used = answer_question(
                                    question,
                                    embedding_model,
                                    doc_index,
                                    library_index,
                                )
                                output_df.at[idx, answer_column_name] = answer

                                if include_sources:
                                    output_df.at[idx, source_column_name] = sources_used

                            except Exception as e:
                                app_logger.error(f"Error processing Excel row {idx} in {uploaded_file.name}: {e}")
                                log_security_event(
                                    "PROCESSING_ERROR",
                                    username=st.session_state.get("username"),
                                    status="failed",
                                    details={
                                        "filename": uploaded_file.name,
                                        "row_index": int(idx),
                                        "message": str(e),
                                    },
                                )
                                write_audit_log(
                                    st.session_state.get("username"),
                                    "generate_excel_answers_error",
                                    status="failed",
                                    details={
                                        "filename": uploaded_file.name,
                                        "row_index": int(idx),
                                        "message": str(e),
                                    },
                                )
                                output_df.at[idx, answer_column_name] = f"Error: {e}"
                                if include_sources:
                                    output_df.at[idx, source_column_name] = ""

                            progress_bar.progress(n / len(rows_to_process))
                            status_text.text(f"Processed {n} of {len(rows_to_process)} rows")

                        st.success("Questionnaire processing complete.")
                        st.dataframe(output_df.head(preview_count), use_container_width=True)

                        output_buffer = BytesIO()
                        with pd.ExcelWriter(output_buffer, engine="openpyxl") as writer:
                            output_df.to_excel(writer, index=False, sheet_name=selected_sheet)

                        output_buffer.seek(0)

                        st.download_button(
                            label="Download Completed Excel File",
                            data=output_buffer,
                            file_name="security_questionnaire_completed.xlsx",
                            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        )
        except Exception as e:
            app_logger.error(f"Error processing Excel upload {getattr(uploaded_file, 'name', 'unknown')}: {e}")
            log_security_event(
                "PROCESSING_ERROR",
                username=st.session_state.get("username"),
                status="failed",
                details={"filename": getattr(uploaded_file, "name", "unknown"), "message": str(e)},
            )
            write_audit_log(
                st.session_state.get("username"),
                "upload_excel_questionnaire_error",
                status="failed",
                details={"filename": getattr(uploaded_file, "name", "unknown"), "message": str(e)},
            )
            st.error(f"Could not read the uploaded Excel file: {e}")


# ---------------------------------
# Tab 3: Word questionnaire autofill
# ---------------------------------
with tab3:
    st.subheader("Upload a Word Questionnaire")
    uploaded_docx = st.file_uploader("Upload .docx file", type=["docx"])

    if uploaded_docx is not None:
        app_logger.info(
            f"Word questionnaire uploaded by {st.session_state.get('username')}: {uploaded_docx.name}"
        )
        log_security_event(
            "WORD_UPLOAD",
            username=st.session_state.get("username"),
            details={"filename": uploaded_docx.name},
        )
        write_audit_log(
            st.session_state.get("username"),
            "upload_word_questionnaire",
            details={"filename": uploaded_docx.name},
        )

        st.info(
            "Best results come from Word questionnaires that use either a Question/Response table "
            "or a question paragraph followed by a blank line."
        )

        if st.button("Generate Word Answers"):
            try:
                app_logger.info(
                    f"User {st.session_state.get('username')} generated Word answers for {uploaded_docx.name}"
                )
                log_security_event(
                    "WORD_ANSWERS_GENERATED",
                    username=st.session_state.get("username"),
                    details={"filename": uploaded_docx.name},
                )
                write_audit_log(
                    st.session_state.get("username"),
                    "generate_word_answers",
                    details={"filename": uploaded_docx.name},
                )

                with st.spinner("Generating Word answers..."):
                    output_doc, table_fills, paragraph_fills = process_word_questionnaire(
                        uploaded_docx,
                        embedding_model,
                        doc_index,
                        library_index,
                    )

                st.success(
                    f"Done. Filled {table_fills} table answers and {paragraph_fills} paragraph-style answers."
                )

                st.download_button(
                    label="Download Completed Word File",
                    data=output_doc,
                    file_name="security_questionnaire_completed.docx",
                    mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                )

            except Exception as e:
                app_logger.error(f"Error processing Word file {uploaded_docx.name}: {e}")
                log_security_event(
                    "PROCESSING_ERROR",
                    username=st.session_state.get("username"),
                    status="failed",
                    details={"filename": uploaded_docx.name, "message": str(e)},
                )
                write_audit_log(
                    st.session_state.get("username"),
                    "generate_word_answers_error",
                    status="failed",
                    details={"filename": uploaded_docx.name, "message": str(e)},
                )
                st.error(f"Could not process the Word questionnaire: {e}")