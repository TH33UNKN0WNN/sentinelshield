import time

LIMIT = 10        
WINDOW = 60       
requests_by_ip = {}
flagged_ips = set()

def is_abusive(ip):
    now = time.time()

    # TODO 1: get this IP's list (empty list if it's new)
    timestamps = requests_by_ip.get(ip, [])

    # TODO 2: keep only timestamps newer than (now - WINDOW)
    timestamps = [t for t in timestamps if t > now - WINDOW]

    # TODO 3: add the current time, save the list back
    timestamps.append(now)
    requests_by_ip[ip] = timestamps

    # TODO 4: too many?
    if len(timestamps) > LIMIT:
        flagged_ips.add(ip)
        return True

    # TODO 5: otherwise fine
    return False