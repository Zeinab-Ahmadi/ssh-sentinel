SSH Sentinel – Login Attempt Analyzer

Video Demo: <...>

Description:

SSH Sentinel is a Python command-line application designed to analyze SSH authentication log files and identify potentially suspicious IP addresses based on repeated failed login attempts.

The main purpose of this project is to help users identify possible brute-force login attempts by examining authentication logs. Brute-force attacks involve repeatedly attempting to log in using different passwords or usernames. By analyzing failed login attempts and counting how frequently each IP address appears, the program can highlight IP addresses that may require further investigation.

After identifying suspicious IP addresses, the program uses the AbuseIPDB API to retrieve additional information about them. This information includes their country, Internet Service Provider (ISP), and abuse confidence score. The collected information is then displayed in a formatted table using the tabulate library.

Features:

Log File Parsing: Reads SSH authentication log files and extracts failed password attempts, usernames, and IP addresses using regular expressions.

Attempt Counting: Counts the number of failed login attempts associated with each IP address using Python's Counter class.

Suspicious IP Detection: Identifies IP addresses whose failed login attempts meet or exceed a user-defined threshold.

IP Information Lookup: Uses the AbuseIPDB API to retrieve information about suspicious IP addresses, including country, ISP, and abuse confidence score.

Formatted Output: Displays the results in a readable table using the tabulate library.

Error Handling: Handles common errors such as missing files, API connection failures, request timeouts, HTTP errors, and API rate limits.

Command-Line Arguments: Allows users to specify the log file, minimum number of failed attempts, and maximum number of IP addresses to display.

Project Structure:

The project consists of the following files:

project.py: Contains the main application and its functions. The main() function handles command-line arguments, reads the log file, processes the entries, identifies suspicious IP addresses, retrieves information from AbuseIPDB, and displays the final report.

The parse_line() function extracts the username and IP address from each relevant log entry using a regular expression.

The count_attempt() function counts failed login attempts for each IP address.

The find_suspicious() function filters IP addresses based on the specified threshold.

Finally, the lookup_ip() function sends HTTP requests to the AbuseIPDB API and retrieves additional information about an IP address. It also handles request-related errors and API rate limits.

test_project.py: Contains pytest tests for the three main processing functions: parse_line(), count_attempt(), and find_suspicious(). These tests check different situations, including empty input, invalid log entries, multiple IP addresses, and different threshold values.

requirements.txt: Lists the external Python libraries required to run the project: requests, tabulate, and pytest.

sample_auth.log: A sample SSH authentication log file obtained from GitHub. It is included to provide sample data for testing the application and demonstrating how it processes SSH authentication logs.

Source: [https://github.com/logpai/loghub]

Design Choices:

I chose regular expressions for parsing log entries because SSH authentication logs follow recognizable text patterns. This makes it possible to extract the required information without processing unrelated log messages.

I used Python's Counter class to count failed attempts because it provides a simple and efficient way to count repeated IP addresses.

The threshold is configurable so users can decide how many failed attempts should be considered suspicious. I also included a maximum limit of ten IP addresses for API lookups to avoid sending too many requests and unnecessarily reaching the API rate limit.

I chose AbuseIPDB because it provides information about reported abusive IP addresses, rather than only providing geographical information. The API key is stored in an environment variable instead of being written directly in the source code, which is a safer way to handle credentials.

I also used exception handling and request timeouts to make the application more reliable when communicating with an external API.

Installation and Usage:

First, install the required dependencies:

pip install -r requirements.txt 

Next, configure your AbuseIPDB API key as an environment variable.

For Windows PowerShell:

$env:ABUSEIPDB_API_KEY="YOUR_API_KEY" 

Then, run the program by providing a log file:

python project.py sample_auth.log 

Users can also specify a custom threshold and the number of results to display:

python project.py sample_auth.log --threshold 5 --top 10 

The default threshold is 5, and the default number of results is 10. The program never performs more than ten API lookups in a single execution.

Testing:

The project uses pytest to test its main processing functions. To execute the tests, run:

pytest -v 

The tests verify that log entries are parsed correctly, failed attempts are counted accurately, and suspicious IP addresses are identified according to the specified threshold.

AI Assistance:

I used AI assistance to help write and improve some of the code comments and to prepare and refine this README file. The project implementation, testing, and debugging were part of my own development process.