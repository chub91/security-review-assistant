# Security Review Assistant

Security Review Assistant is an AI-assisted Streamlit application for analyzing compliance and security documentation and generating draft answers for security questionnaires.

It is designed to support workflows such as:

- Security questionnaire response generation
- SOC 2 evidence lookup
- Policy and control documentation analysis
- Word and Excel questionnaire autofill
- Security-focused access control and audit logging

## Features

- Semantic retrieval across source documents using embeddings and FAISS
- Draft questionnaire responses using the OpenAI API
- Support for PDF, DOCX, XLSX, CSV, TXT, and MD source files
- Excel and Word questionnaire processing
- Password-protected login with bcrypt hash verification
- Strong password policy via local password manager utility
- Structured application and security audit logging

## Tech Stack

- Python
- Streamlit
- OpenAI API
- SentenceTransformers
- FAISS
- Pandas
- PyPDF
- python-docx
- bcrypt
- python-dotenv

## Local Setup

### 1. Clone the repo

```bash
git clone https://github.com/chub91/security-review-assistant.git
cd security-review-assistant

### 2. Install dependencies from requirements.txt

```text
streamlit
openai
faiss-cpu
numpy
pandas
pypdf
python-docx
sentence-transformers
python-dotenv
openpyxl
bcrypt

```bash
pip install -r requirements.txt


### 3. Create your local credentials file

Copy creds.example to creds.env and fill in your own values.

Example:

OPENAI_API_KEY=your_openai_api_key_here
APP_USERNAME=your_username
APP_PASSWORD_HASH=your_bcrypt_hash_here
APP_ADMIN_USERNAME=your_username

### 4. Add local source documents

Create a sources/ folder and place your local reference documents there.

### 5. Run the application
streamlit run app.py

Or on Windows, double-click:

run_security_review_assistant.bat

open_password_manager.bat

