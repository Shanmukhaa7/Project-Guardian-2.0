import sys, csv, json, re, os

PHONE_RE = re.compile(r'\b(?:\+?91[-\s]?|0)?([6-9]\d{9})\b')
GENERIC_10_DIGIT_RE = re.compile(r'\b(\d{10})\b')
AADHAR_RE = re.compile(r'\b(\d{12})\b')
PASSPORT_RE = re.compile(r'\b([A-Z]{1}[0-9]{7})\b', re.I)
UPI_RE = re.compile(r'([a-zA-Z0-9._%-]{1,})@([a-zA-Z]{2,})')
EMAIL_RE = re.compile(r'([a-zA-Z0-9._%+-]{1,})@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})')
IPV4_RE = re.compile(r'\b((?:\d{1,3}\.){3}\d{1,3})\b')

def mask_phone(ph):
    s = re.sub(r'\D', '', ph or '')
    if len(s) >= 10:
        s = s[-10:]
        return s[:2] + 'X'*(6) + s[-2:]
    return '[REDACTED_PII]'

def mask_aadhar(a):
    s = re.sub(r'\D', '', a or '')
    if len(s) == 12:
        return s[:4] + 'X'*4 + s[-4:]
    return '[REDACTED_PII]'

def mask_passport(p):
    p = (p or '')
    if len(p) >= 2:
        return p[0] + 'X'*(max(3, len(p)-3)) + p[-2:]
    return '[REDACTED_PII]'

def mask_email(e):
    m = EMAIL_RE.match(e or '')
    if m:
        user, domain = m.group(1), m.group(2)
        keep = user[:2]
        return keep + 'XXX' + '@' + domain
    return '[REDACTED_PII]'

def mask_upi(u):
    m = UPI_RE.match(u or '')
    if m:
        user, domain = m.group(1), m.group(2)
        keep = user[:2]
        return keep + 'XXX' + '@' + domain
    return '[REDACTED_PII]'

def mask_name(n):
    if not n: return '[REDACTED_PII]'
    parts = n.split()
    masked = []
    for p in parts:
        if len(p) == 1:
            masked.append(p + 'XXX')
        else:
            masked.append(p[0] + 'X'*(len(p)-1))
    return ' '.join(masked)

def mask_ip(ip):
    m = IPV4_RE.search(ip or '')
    if m:
        parts = m.group(1).split('.')
        parts[-1] = 'X'
        return '.'.join(parts)
    return '[REDACTED_PII]'

def present(v):
    return v is not None and str(v).strip() != ''

def detect_and_redact(record_json):
    is_pii = False
    redacted = dict(record_json)
    phone_candidates = []
    for k in ['phone', 'contact']:
        v = record_json.get(k)
        if present(v):
            if PHONE_RE.search(str(v)) or GENERIC_10_DIGIT_RE.search(str(v)):
                phone_candidates.append(k)
    if phone_candidates:
        is_pii = True
        for k in phone_candidates:
            redacted[k] = mask_phone(str(record_json.get(k)))
    aadhar = record_json.get('aadhar')
    if present(aadhar) and AADHAR_RE.search(str(aadhar)):
        is_pii = True
        redacted['aadhar'] = mask_aadhar(str(aadhar))
    passport = record_json.get('passport')
    if present(passport) and PASSPORT_RE.search(str(passport)):
        is_pii = True
        redacted['passport'] = mask_passport(str(passport))
    upi = record_json.get('upi_id') or record_json.get('username')
    if present(upi) and '@' in str(upi):
        if UPI_RE.search(str(upi)):
            is_pii = True
            redacted['upi_id'] = mask_upi(str(upi))
            if 'username' in redacted:
                redacted['username'] = mask_upi(str(upi))
    B_count = 0
    B_flags = {}
    name_full = None
    if present(record_json.get('first_name')) and present(record_json.get('last_name')):
        B_count += 1
        B_flags['name'] = True
        name_full = (str(record_json.get('first_name')).strip() + ' ' + str(record_json.get('last_name')).strip())
        redacted['first_name'] = mask_name(str(record_json.get('first_name')))
        redacted['last_name'] = mask_name(str(record_json.get('last_name')))
    elif present(record_json.get('name')):
        nm = str(record_json.get('name')).strip()
        if len(nm.split()) >= 2:
            B_count += 1
            B_flags['name'] = True
            name_full = nm
            redacted['name'] = mask_name(nm)
    if present(record_json.get('email')) and EMAIL_RE.search(str(record_json.get('email'))):
        B_count += 1
        B_flags['email'] = True
        redacted['email'] = mask_email(str(record_json.get('email')))
    addr = record_json.get('address')
    city = record_json.get('city') or record_json.get('region') or record_json.get('state')
    pin = record_json.get('pin_code') or record_json.get('pin') or record_json.get('pincode')
    if present(addr) and present(city) and present(pin):
        B_count += 1
        B_flags['address'] = True
        redacted['address'] = '[REDACTED_PII]'
        redacted['city'] = '[REDACTED_PII]'
        s_pin = re.sub(r'\D', '', str(pin))
        if len(s_pin) >= 3:
            redacted['pin_code'] = 'X'*(len(s_pin)-2) + s_pin[-2:]
        else:
            redacted['pin_code'] = '[REDACTED_PII]'
    dev = record_json.get('device_id')
    ip = record_json.get('ip_address') or record_json.get('ip')
    if present(dev) or (present(ip) and IPV4_RE.search(str(ip))):
        B_count += 1
        B_flags['device_or_ip'] = True
        if present(dev):
            redacted['device_id'] = '[REDACTED_PII]'
        if present(ip):
            redacted['ip_address'] = mask_ip(str(ip))
    if B_count >= 2:
        is_pii = True
    return redacted, bool(is_pii)

def main(infile):
    outname = '/mnt/data/redacted_output_M_S_Shanmukhaa.csv'
    with open(infile, newline='', encoding='utf-8') as inf, open(outname, 'w', newline='', encoding='utf-8') as outf:
        reader = csv.DictReader(inf)
        writer = csv.writer(outf)
        writer.writerow(['record_id', 'redacted_data_json', 'is_pii'])
        for row in reader:
            rid = row.get('record_id') or row.get('id') or ''
            data_json_raw = row.get('Data_json') or row.get('data_json') or row.get('data') or '{}'
            try:
                parsed = json.loads(data_json_raw)
            except Exception:
                try:
                    parsed = json.loads(data_json_raw.replace("'", '"'))
                except Exception:
                    parsed = {}
            redacted, is_pii = detect_and_redact(parsed)
            redacted_json_str = json.dumps(redacted, ensure_ascii=False)
            writer.writerow([rid, redacted_json_str, str(is_pii)])
    print('Wrote', outname)

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print('Usage: python3 detector_full_M_S_Shanmukhaa.py input.csv')
        sys.exit(1)
    infile = sys.argv[1]
    if not os.path.exists(infile):
        print('Input file not found:', infile)
        sys.exit(2)
    main(infile)
