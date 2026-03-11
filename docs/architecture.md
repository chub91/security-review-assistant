# Architecture Overview

## Purpose

Security Review Assistant helps automate security questionnaire and compliance review workflows using retrieval-augmented generation.

## Main Components

### 1. Authentication
- Username-based login
- bcrypt password hash verification
- local credential loading from `creds.env`

### 2. Document Ingestion
Supported file types:
- XLSX
- CSV
- DOCX
- PDF
- TXT
- MD

### 3. Retrieval Pipeline
- SentenceTransformers generates embeddings
- FAISS stores and searches vectorized content
- Answer library rows are prioritized when available

### 4. Answer Generation
- OpenAI API generates concise draft responses
- outputs are capped to a configurable max length

### 5. Output Workflows
- pasted question answering
- Excel questionnaire autofill
- Word questionnaire autofill

### 6. Logging
- `logs/app.log` for general app events
- `logs/security_audit.log` for security-relevant events

## Data Flow

User Question  
→ embedding search  
→ matching context retrieval  
→ LLM response generation  
→ answer output / questionnaire fill