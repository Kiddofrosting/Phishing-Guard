import os
import re
import hashlib
import zipfile
import tempfile
from engine.url_analyzer import analyze_url

SUSPICIOUS_EXTENSIONS = ['.exe', '.bat', '.cmd', '.scr', '.pif', '.com', '.vbs',
                          '.js', '.jse', '.wsf', '.wsh', '.ps1', '.msi', '.dll']

MACRO_PATTERNS = [
    r'AutoOpen', r'AutoExec', r'Auto_Open', r'Document_Open', r'Workbook_Open',
    r'Shell\s*\(', r'WScript\.Shell', r'CreateObject', r'PowerShell',
    r'cmd\.exe', r'mshta', r'regsvr32', r'certutil', r'bitsadmin',
    r'base64', r'invoke-expression', r'IEX\s*\(', r'DownloadFile', r'WebClient'
]

def compute_hash(filepath):
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
            md5.update(chunk)
    return sha256.hexdigest(), md5.hexdigest()

def extract_urls_from_text(text):
    pattern = re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+', re.IGNORECASE)
    return list(set(pattern.findall(text)))

def analyze_pdf(filepath):
    urls = []
    flags = []
    score = 0
    try:
        import fitz  # PyMuPDF
        doc = fitz.open(filepath)
        text = ''
        for page in doc:
            text += page.get_text()
            for link in page.get_links():
                if link.get('uri'):
                    urls.append(link['uri'])
        doc.close()

        urls += extract_urls_from_text(text)
        urls = list(set(urls))

        # Check for JavaScript in PDF
        if b'/JavaScript' in open(filepath, 'rb').read() or b'/JS' in open(filepath, 'rb').read():
            score += 20
            flags.append('JavaScript found in PDF (high risk)')

        # Check for auto-open actions
        raw = open(filepath, 'rb').read()
        if b'/OpenAction' in raw or b'/AA' in raw:
            score += 15
            flags.append('Auto-open action detected in PDF')

    except Exception as e:
        flags.append(f'PDF analysis error: {str(e)}')
        score += 10

    return urls, flags, score

def analyze_docx(filepath):
    urls = []
    flags = []
    score = 0
    try:
        from docx import Document
        doc = Document(filepath)
        text = '\n'.join([p.text for p in doc.paragraphs])
        urls = extract_urls_from_text(text)

        # Check for macros (VBA) - docx files shouldn't have macros
        if filepath.endswith('.docm') or filepath.endswith('.xlsm'):
            score += 20
            flags.append('Macro-enabled document detected')

        # Check for external relationships
        for rel in doc.part.rels.values():
            if 'http' in str(rel.target_ref):
                urls.append(str(rel.target_ref))

    except Exception as e:
        flags.append(f'DOCX analysis error: {str(e)}')
        score += 10

    return urls, flags, score

def analyze_xlsx(filepath):
    urls = []
    flags = []
    score = 0
    try:
        import openpyxl
        wb = openpyxl.load_workbook(filepath, data_only=True)
        for sheet in wb.worksheets:
            for row in sheet.iter_rows():
                for cell in row:
                    val = str(cell.value or '')
                    if 'http' in val:
                        urls += extract_urls_from_text(val)

        # Check for macro patterns in raw file
        with open(filepath, 'rb') as f:
            raw = f.read().decode(errors='ignore')
        for pattern in MACRO_PATTERNS:
            if re.search(pattern, raw, re.IGNORECASE):
                score += 10
                flags.append(f'Macro pattern detected: {pattern}')
                break

    except Exception as e:
        flags.append(f'XLSX analysis error: {str(e)}')

    return urls, flags, score

def analyze_zip(filepath):
    urls = []
    flags = []
    score = 0
    suspicious_files = []

    try:
        with zipfile.ZipFile(filepath, 'r') as z:
            names = z.namelist()
            for name in names:
                ext = os.path.splitext(name)[1].lower()
                if ext in SUSPICIOUS_EXTENSIONS:
                    suspicious_files.append(name)
                    score += 15

            if suspicious_files:
                flags.append(f'Suspicious files in ZIP: {", ".join(suspicious_files[:5])}')

            # Check for nested zips
            nested_zips = [n for n in names if n.endswith('.zip')]
            if nested_zips:
                score += 10
                flags.append(f'{len(nested_zips)} nested ZIP(s) detected')

            # Extract text from text files
            for name in names:
                if name.endswith(('.txt', '.html', '.htm', '.xml')):
                    try:
                        with z.open(name) as f:
                            content = f.read().decode(errors='ignore')
                            urls += extract_urls_from_text(content)
                    except Exception:
                        pass

    except zipfile.BadZipFile:
        flags.append('Invalid or corrupted ZIP file')
        score += 20
    except Exception as e:
        flags.append(f'ZIP analysis error: {str(e)}')

    return urls, flags, score, suspicious_files

def analyze_file(filepath, filename):
    score = 0
    flags = []
    breakdown = {}
    url_results = []

    # File hash
    sha256, md5 = compute_hash(filepath)
    breakdown['hashes'] = {'sha256': sha256, 'md5': md5}

    # File size
    size = os.path.getsize(filepath)
    size_pts = 0
    if size == 0:
        size_pts = 20
        flags.append('Empty file (suspicious)')
        score += size_pts
    breakdown['size'] = {'bytes': size, 'points': size_pts}

    # File type analysis
    ext = os.path.splitext(filename)[1].lower()
    extracted_urls = []
    type_flags = []
    type_score = 0

    if ext == '.pdf':
        extracted_urls, type_flags, type_score = analyze_pdf(filepath)
    elif ext in ('.docx', '.docm'):
        extracted_urls, type_flags, type_score = analyze_docx(filepath)
    elif ext in ('.xlsx', '.xlsm'):
        extracted_urls, type_flags, type_score = analyze_xlsx(filepath)
    elif ext == '.zip':
        extracted_urls, type_flags, type_score, sus_files = analyze_zip(filepath)
        breakdown['zip_contents'] = {'suspicious_files': sus_files}
    elif ext in SUSPICIOUS_EXTENSIONS:
        type_score = 40
        type_flags.append(f'Directly executable file type: {ext}')
    else:
        # Generic text extraction
        try:
            with open(filepath, 'r', errors='ignore') as f:
                content = f.read()
            extracted_urls = extract_urls_from_text(content)
            # Check for macro patterns
            for pattern in MACRO_PATTERNS:
                if re.search(pattern, content, re.IGNORECASE):
                    type_score += 8
                    type_flags.append(f'Suspicious code pattern: {pattern}')
        except Exception:
            pass

    score += type_score
    flags.extend(type_flags)
    breakdown['file_type'] = {'extension': ext, 'type_score': type_score, 'flags': type_flags}

    # Analyze extracted URLs
    extracted_urls = list(set(extracted_urls))[:10]
    url_pts = 0
    for url in extracted_urls:
        if url.startswith(('http://', 'https://')):
            result = analyze_url(url)
            url_results.append(result)
            if result['score'] > 40:
                url_pts += 5

    url_pts = min(url_pts, 20)
    score += url_pts
    if extracted_urls:
        flags.append(f'{len(extracted_urls)} URL(s) extracted from file, {len([r for r in url_results if r["score"] > 40])} suspicious')
    breakdown['embedded_urls'] = {
        'total': len(extracted_urls),
        'suspicious': len([r for r in url_results if r['score'] > 40]),
        'points': url_pts
    }

    score = min(score, 100)

    return {
        'filename': filename,
        'sha256': sha256,
        'md5': md5,
        'size': size,
        'score': score,
        'flags': flags,
        'breakdown': breakdown,
        'url_results': url_results,
        'extracted_urls': extracted_urls
    }
