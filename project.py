import argparse, re, sys, requests, os
from collections import Counter
from tabulate import tabulate

# Load the API key from enironment variables
API_KEY = os.environ.get("ABUSEIPDB_API_KEY")

class RateLimitError(Exception):
    pass

def main():

    # Parse command-line arguments
    parser = argparse.ArgumentParser()
    parser.add_argument("logfile", help="Path to the log file")
    parser.add_argument("--threshold", default=5, help="Minimum number of failed attempts", type=int)
    parser.add_argument("--top", default=10, help="Number of top results to display", type=int)
    args = parser.parse_args()

    if args.threshold < 1 or args.top < 1:
        parser.error("threshold and top must be positive integers.")

    # Read the log file and parse each line
    try:
        with open(args.logfile) as file:
            entries = []
            for line in file:
                entry = parse_line(line)
                if entry is not None:
                    entries.append(entry)

    except FileNotFoundError:
        sys.exit("Error: File not found.")

    # Find suspicious IP addresses
    suspicious = find_suspicious(count_attempt(entries), args.threshold)
    if not suspicious:
        print("No suspicious IP addresses found.")
        return

    # Retrieve information for the top 10 IP addresses
    info = []
    for ip, count in suspicious[:min(args.top, 10)]:
        try:
            entry = lookup_ip(ip)

        except RateLimitError:
            print("API rate limit exceeded. Stopping further requests.")
            break

        if entry is None:
            continue

        entry["ip"] = ip
        entry["count"] = count
        info.append(entry)

    if not info:
        print("Could not retrieve information for suspicious IPs.")
        return

    # Display the final report
    print(tabulate(
        info,
        headers={
            "ip": "IP",
            "Country": "Country",
            "count": "Count",
            "ISP": "ISP",
            "Abuse Score": "Abuse Score"
            },
            tablefmt="grid"
        ))

# Extract failed login attempts and return the username and IP address
def parse_line(line):
    matches = re.search(r"Failed password for (.* )?(\S+) from (\d+\.\d+\.\d+\.\d+)", line)
    if matches:
        return {"Username": matches.group(2), "IP": matches.group(3)}
    return None

# Count the number of failed attempts for each IP address 
def count_attempt(entries):
    IPs = []
    for entry in entries:
        IPs.append(entry["IP"])
    return Counter(IPs)

# Return IP addresses that meet or exceed the specified threshold
def find_suspicious(counts, threshold):
    counts = counts.most_common()
    suspicious = []
    for ip, count in counts:
        if count >= threshold:
            suspicious.append((ip, count))
    return suspicious   

# Retrieve IP information from AbuseIPDB
def lookup_ip(ip):
    if not API_KEY:
        raise SystemExit("Error: API key not found.")
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Key": API_KEY,
        "Accept": "application/json"
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
        "verbose": ""
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            params=params,
            timeout=10
        )
        if response.status_code == 429:
            raise RateLimitError
        
        response.raise_for_status()
        data = response.json()["data"]

        return {
            "Country": data.get("countryName"),
            "ISP": data.get("isp"),
            "Abuse Score": data.get("abuseConfidenceScore"),
        }

    except requests.exceptions.Timeout:
        print(f"Timeout while checking {ip}.")

    except requests.exceptions.ConnectionError:
        print(f"Connection failed while checking {ip}.")

    except requests.exceptions.HTTPError as error:
        print(f"HTTP Error for {ip}: {error}")

    except requests.exceptions.RequestException as error:
        print(f"Request Error for {ip}: {error}")

    return None

if __name__ == "__main__":
    main()
