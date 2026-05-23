import csv

DATASET_FILE = "Email Dataset.csv"
THRESHOLD = 4

keywords = {
    "verify": 2,
    "confirm": 2,
    "login": 2,
    "password": 2,
    "account": 1,
    "security": 1,
    "alert": 1,
    "update": 1,
    "billing": 1,
    "payment": 1,
    "click": 1,
    "link": 1,
    "suspended": 2,
    "limited": 2,
    "attached": 1,
    "invoice": 1,
    "bank": 2,
    "unauthorized": 2,
    "immediately": 2,
    "urgent": 2,
    "confirm now": 2,
    "verify now": 2,
    "action required": 2,
    "account suspended": 2
}

dataset = []
analysis_results = []
analysis_done = False


def load_dataset():
    global dataset, analysis_results, analysis_done

    dataset = []
    analysis_results = []
    analysis_done = False

    try:
        with open(DATASET_FILE, "r", encoding="utf-8", newline="") as file:
            reader = csv.DictReader(file)
            for row in reader:
                dataset.append(row)

        print("\nDataset loaded successfully.")
        print(f"Total emails loaded: {len(dataset)}")
        return True

    except FileNotFoundError:
        print("\nError: Dataset file not found.")
        print(f"Make sure '{DATASET_FILE}' is in the same folder as this script.")
        return False

    except Exception as e:
        print("\nError while loading dataset.")
        print(f"Details: {e}")
        return False


def analyze_content(subject, email_text):
    text = (subject + " " + email_text).lower()
    score = 0
    matched = []

    for phrase, points in keywords.items():
        if phrase in text:
            score += points
            matched.append(phrase)

    return score, matched


def analyze_sender(sender):
    sender = sender.lower().strip()
    score = 0
    sender_flags = []

    suspicious_domains = [
        "paypa1.com",
        "bank-secure.com",
        "security-alert.com",
        "verify-now.com",
        "account-protect.com",
        "login-check.com"
    ]

    suspicious_words = [
        "secure",
        "verify",
        "alert",
        "support",
        "update",
        "billing",
        "payment"
    ]

    known_brand_typos = [
        "paypa1",
        "micr0soft",
        "arnazon",
        "g00gle",
        "app1e"
    ]

    for domain in suspicious_domains:
        if domain in sender:
            score += 2
            sender_flags.append(f"suspicious domain: {domain}")

    for word in suspicious_words:
        if word in sender:
            score += 1
            sender_flags.append(f"suspicious sender word: {word}")

    for typo in known_brand_typos:
        if typo in sender:
            score += 2
            sender_flags.append(f"brand typo detected: {typo}")

    if "@" not in sender:
        score += 1
        sender_flags.append("invalid sender format")

    return score, sender_flags


def classify_email(total_score):
    if total_score >= THRESHOLD:
        return "phishing"
    return "legitimate"


def analyze_dataset():
    global analysis_results, analysis_done

    if not dataset:
        print("\nNo dataset loaded. Please load the dataset first.")
        return

    analysis_results = []

    for row in dataset:
        subject = row.get("subject", "")
        email_text = row.get("email_text", "")
        sender = row.get("sender", "")
        actual = row.get("label", "").strip().lower()

        content_score, matched_keywords = analyze_content(subject, email_text)
        sender_score, sender_flags = analyze_sender(sender)

        total_score = content_score + sender_score
        prediction = classify_email(total_score)
        status = "Correct" if prediction == actual else "Wrong"

        result = {
            "id": row.get("id", ""),
            "subject": subject,
            "sender": sender,
            "matched_keywords": matched_keywords,
            "sender_flags": sender_flags,
            "content_score": content_score,
            "sender_score": sender_score,
            "risk_score": total_score,
            "prediction": prediction,
            "actual": actual,
            "status": status
        }

        analysis_results.append(result)

    analysis_done = True

    print("\nAnalysis completed successfully.")
    print(f"Total emails analyzed: {len(analysis_results)}")


def show_summary():
    if not analysis_done:
        print("\nNo analysis available. Please run the analysis first.")
        return

    total = len(analysis_results)

    tp = sum(1 for item in analysis_results if item["prediction"] == "phishing" and item["actual"] == "phishing")
    tn = sum(1 for item in analysis_results if item["prediction"] == "legitimate" and item["actual"] == "legitimate")
    fp = sum(1 for item in analysis_results if item["prediction"] == "phishing" and item["actual"] == "legitimate")
    fn = sum(1 for item in analysis_results if item["prediction"] == "legitimate" and item["actual"] == "phishing")

    correct = tp + tn
    wrong = fp + fn

    accuracy = (correct / total) * 100 if total > 0 else 0
    precision = (tp / (tp + fp)) * 100 if (tp + fp) > 0 else 0
    recall = (tp / (tp + fn)) * 100 if (tp + fn) > 0 else 0

    print()
    print("ANALYSIS SUMMARY")
    print()
    print(f"Total emails analyzed: {total}")
    print(f"Correct predictions: {correct}")
    print(f"Wrong predictions: {wrong}")
    print(f"Accuracy: {accuracy:.2f}%")
    print(f"Precision: {precision:.2f}%")
    print(f"Recall: {recall:.2f}%")
    print(f"True Positives: {tp}")
    print(f"True Negatives: {tn}")
    print(f"False Positives: {fp}")
    print(f"False Negatives: {fn}")
    print()


def show_detailed_results():
    if not analysis_done:
        print("\nNo analysis available. Please run the analysis first.")
        return

    print()
    print("DETAILED RESULTS")
    print()

    for item in analysis_results:
        print()
        print(f"ID: {item['id']}")
        print(f"Subject: {item['subject']}")
        print(f"Sender: {item['sender']}")
        print("Matched keywords:", ", ".join(item["matched_keywords"]) if item["matched_keywords"] else "None")
        print("Sender flags:", ", ".join(item["sender_flags"]) if item["sender_flags"] else "None")
        print(f"Content score: {item['content_score']}")
        print(f"Sender score: {item['sender_score']}")
        print(f"Risk score: {item['risk_score']}")
        print(f"System prediction: {item['prediction']}")
        print(f"Dataset label: {item['actual']}")
        print(f"Status: {item['status']}")

    print()


def show_incorrect_predictions():
    if not analysis_done:
        print("\nNo analysis available. Please run the analysis first.")
        return

    wrong_items = [item for item in analysis_results if item["status"] == "Wrong"]

    print()
    print("INCORRECT PREDICTIONS")
    print()

    if not wrong_items:
        print("No incorrect predictions found.")
        return

    for item in wrong_items:
        print()
        print(f"ID: {item['id']}")
        print(f"Subject: {item['subject']}")
        print(f"Sender: {item['sender']}")
        print("Matched keywords:", ", ".join(item["matched_keywords"]) if item["matched_keywords"] else "None")
        print("Sender flags:", ", ".join(item["sender_flags"]) if item["sender_flags"] else "None")
        print(f"Content score: {item['content_score']}")
        print(f"Sender score: {item['sender_score']}")
        print(f"Risk score: {item['risk_score']}")
        print(f"System prediction: {item['prediction']}")
        print(f"Dataset label: {item['actual']}")
        print(f"Status: {item['status']}")

    print()


def show_correct_and_wrong_ids():
    if not analysis_done:
        print("\nNo analysis available. Please run the analysis first.")
        return

    correct_ids = [item["id"] for item in analysis_results if item["status"] == "Correct"]
    wrong_ids = [item["id"] for item in analysis_results if item["status"] == "Wrong"]

    print()
    print("RESULT IDS")
    print()

    print("Correct IDs:")
    if correct_ids:
        print(", ".join(correct_ids))
    else:
        print("None")

    print("\nWrong IDs:")
    if wrong_ids:
        print(", ".join(wrong_ids))
    else:
        print("None")

    print()


def save_results_to_csv():
    if not analysis_done:
        print("\nNo analysis available. Please run the analysis first.")
        return

    output_file = "results.csv"

    try:
        with open(output_file, "w", encoding="utf-8", newline="") as file:
            fieldnames = [
                "id",
                "subject",
                "sender",
                "matched_keywords",
                "sender_flags",
                "content_score",
                "sender_score",
                "risk_score",
                "prediction",
                "actual",
                "status"
            ]

            writer = csv.DictWriter(file, fieldnames=fieldnames)
            writer.writeheader()

            for item in analysis_results:
                writer.writerow({
                    "id": item["id"],
                    "subject": item["subject"],
                    "sender": item["sender"],
                    "matched_keywords": ", ".join(item["matched_keywords"]),
                    "sender_flags": ", ".join(item["sender_flags"]),
                    "content_score": item["content_score"],
                    "sender_score": item["sender_score"],
                    "risk_score": item["risk_score"],
                    "prediction": item["prediction"],
                    "actual": item["actual"],
                    "status": item["status"]
                })

        print(f"\nResults saved successfully to {output_file}")

    except Exception as e:
        print("\nError while saving results.")
        print(f"Details: {e}")


def post_action_menu():
    while True:
        print()
        print("1. Back to main menu")
        print("2. Exit")
        print()

        choice = input("Select an option (1-2): ").strip()

        if choice == "1":
            return "back"
        elif choice == "2":
            return "exit"
        else:
            print("\nInvalid option. Please choose 1 or 2.")


def print_start_menu():
    print()
    print("PHISHING EMAIL DETECTION SYSTEM")
    print()
    print("1. Load dataset")
    print("2. Exit")
    print()


def print_main_menu():
    print()
    print("MAIN MENU")
    print()
    print("1. Run phishing analysis")
    print("2. Show analysis summary")
    print("3. Show detailed results")
    print("4. Show incorrect predictions")
    print("5. Show correct and wrong IDs")
    print("6. Save results to CSV")
    print("7. Back to start menu")
    print("8. Exit")
    print()


def main():
    while True:
        print_start_menu()
        choice = input("Select an option (1-2): ").strip()

        if choice == "1":
            success = load_dataset()

            if success:
                while True:
                    print_main_menu()
                    sub_choice = input("Select an option (1-8): ").strip()

                    if sub_choice == "1":
                        analyze_dataset()
                        action = post_action_menu()
                        if action == "exit":
                            print("\nExiting program. bye!")
                            return

                    elif sub_choice == "2":
                        show_summary()
                        action = post_action_menu()
                        if action == "exit":
                            print("\nExiting program. bye!")
                            return

                    elif sub_choice == "3":
                        show_detailed_results()
                        action = post_action_menu()
                        if action == "exit":
                            print("\nExiting program. bye!")
                            return

                    elif sub_choice == "4":
                        show_incorrect_predictions()
                        action = post_action_menu()
                        if action == "exit":
                            print("\nExiting program. bye!")
                            return

                    elif sub_choice == "5":
                        show_correct_and_wrong_ids()
                        action = post_action_menu()
                        if action == "exit":
                            print("\nExiting program. bye!")
                            return

                    elif sub_choice == "6":
                        save_results_to_csv()
                        action = post_action_menu()
                        if action == "exit":
                            print("\nExiting program. bye!")
                            return

                    elif sub_choice == "7":
                        print("\nReturning to start menu...")
                        break

                    elif sub_choice == "8":
                        print("\nExiting program. bye!")
                        return

                    else:
                        print("\nInvalid option. Please choose a number from 1 to 8.")

        elif choice == "2":
            print("\nExiting program. bye!")
            break

        else:
            print("\nInvalid option. Please choose a number from 1 to 2.")


if __name__ == "__main__":
    main()