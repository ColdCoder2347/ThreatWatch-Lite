import re

bad_ips = ['203.0.113.4', '192.168.1.100', '8.8.8.8', '1.10.10.0', '103.11.20.0','150.80.54.42']

def check_ips_in_log(log_file):
    with open(log_file, 'r') as file:
        logs = file.readlines()
        
    ip_pattern = re.compile(r'\d+\.\d+\.\d+\.\d+')
    bad_ip_alerts = []

    for line in logs:
        ips = ip_pattern.findall(line)
        for ip in ips:
            if ip in bad_ips:
                bad_ip_alerts.append(ip)
                
    return bad_ip_alerts

def check_line_for_bad_ips(line):
    ip_pattern = re.compile(r'\d+\.\d+\.\d+\.\d+')
    detected_ips = []
    ips = ip_pattern.findall(line)
    for ip in ips:
        if ip in bad_ips:
            detected_ips.append(ip)
    return detected_ips
