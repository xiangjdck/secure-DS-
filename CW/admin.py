
import sys
import requests

SERVER_URL = "http://127.0.0.1:5000"


def open_election():
    try:
        response = requests.post(
            SERVER_URL + "/election/open",
            timeout=5
        )

        print("HTTP status:", response.status_code)
        print("Server response:", response.json())

    except requests.exceptions.RequestException as error:
        print("Could not contact server:", error)


def close_election():
    try:
        response = requests.post(
            SERVER_URL + "/election/close",
            timeout=5
        )

        print("HTTP status:", response.status_code)
        print("Server response:", response.json())

    except requests.exceptions.RequestException as error:
        print("Could not contact server:", error)


def get_status():
    try:
        response = requests.get(
            SERVER_URL + "/status",
            timeout=5
        )

        print("HTTP status:", response.status_code)
        print("Server response:", response.json())

    except requests.exceptions.RequestException as error:
        print("Could not contact server:", error)


if __name__ == "__main__":

    if len(sys.argv) != 2:
        print("Usage: python admin.py open | close | status")
        sys.exit(1)

    action = sys.argv[1]

    if action == "open":
        open_election()

    elif action == "close":
        close_election()

    elif action == "status":
        get_status()

    else:
        print("Invalid action.")
        print("Usage: python admin.py open | close | status")
        sys.exit(1)
