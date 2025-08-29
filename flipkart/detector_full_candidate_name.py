#!/usr/bin/env python3
"""
PII Detector and Redactor for Cybersecurity Challenge
Author: [Anand Babu]
"""

import pandas as pd
import json
import re
import sys
from typing import Dict, Tuple, Any, List

class PIIDetectorRedactor:
    def __init__(self):
        # Common UPI provider patterns
        upi_providers = ['paytm', 'ybl', 'okaxis', 'hdfcbank', 'icici', 'sbi', 'axis', 'kotak', 
                        'phonepe', 'indianbank', 'pnb', 'canara', 'unionbank', 'yesbank', 'federal',
                        'karnataka', 'punjab', 'andhra', 'maharashtra', 'ibl']

        # Regex patterns for standalone PII
        self.phone_pattern = re.compile(r'\b\d{10}\b')  # 10-digit phone number
        self.aadhar_pattern = re.compile(r'\b\d{12}\b')  # 12-digit aadhar
        self.passport_pattern = re.compile(r'\b[A-Z]\d{7}\b')  # Passport format like P1234567

        # More specific UPI pattern - username@provider (no dots in domain)
        upi_pattern_str = r'\b[\w\d]+@(' + '|'.join(upi_providers) + r')\b'
        self.upi_pattern = re.compile(upi_pattern_str, re.IGNORECASE)

        # Email pattern - must have dot in domain
        self.email_pattern = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')

        # IP address pattern  
        self.ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')

    def convert_scientific_to_number(self, value: str) -> str:
        """Convert scientific notation to regular number string"""
        try:
            # Check if it's in scientific notation
            if 'e+' in str(value).lower() or 'e-' in str(value).lower():
                number = float(value)
                # Convert to integer if it's a whole number
                if number.is_integer():
                    return str(int(number))
                else:
                    return str(number)
            return str(value)
        except:
            return str(value)

    def is_full_name(self, name: str) -> bool:
        """Check if string contains both first and last name"""
        if not name or not isinstance(name, str):
            return False
        parts = name.strip().split()
        return len(parts) >= 2 and all(part.isalpha() for part in parts)

    def is_full_address(self, address: str) -> bool:
        """Check if string contains a full address with street, city, and pin code"""
        if not address or not isinstance(address, str):
            return False
        # Check for pin code pattern (6 digits)
        has_pin = bool(re.search(r'\b\d{6}\b', address))
        # Check for street/road indicators and comma separation
        has_street_indicators = bool(re.search(r'\b(road|street|avenue|lane|plot|sector|nagar|colony|cross|circle|main)\b', address.lower()))
        # Should have multiple parts separated by commas
        parts = [part.strip() for part in address.split(',')]
        has_multiple_parts = len(parts) >= 2

        return has_pin and (has_street_indicators or has_multiple_parts)

    def detect_standalone_pii(self, data: Dict) -> List[str]:
        """Detect standalone PII fields"""
        pii_fields = []

        for key, value in data.items():
            if value is None:
                continue

            value_str = self.convert_scientific_to_number(str(value))

            # Check phone number (10 digits)
            if key == 'phone' or (len(value_str) == 10 and value_str.isdigit()):
                pii_fields.append(key)

            # Check aadhar (12 digits)
            elif key == 'aadhar' or (self.aadhar_pattern.match(value_str) and len(value_str) == 12):
                pii_fields.append(key)

            # Check passport
            elif key == 'passport' or self.passport_pattern.match(value_str):
                pii_fields.append(key)

            # Check UPI ID (more specific pattern)
            elif key == 'upi_id' or self.upi_pattern.match(value_str):
                pii_fields.append(key)

        return pii_fields

    def detect_combinatorial_pii(self, data: Dict) -> List[str]:
        """Detect combinatorial PII - need 2+ fields together"""
        combinatorial_elements = []

        for key, value in data.items():
            if value is None:
                continue

            value_str = str(value)

            # Check for full name
            if key == 'name' and self.is_full_name(value_str):
                combinatorial_elements.append(key)

            # Check for email (only if it's not a UPI)
            elif key == 'email' and self.email_pattern.match(value_str) and not self.upi_pattern.match(value_str):
                combinatorial_elements.append(key)

            # Check for full address
            elif key == 'address' and self.is_full_address(value_str):
                combinatorial_elements.append(key)

        # Only return PII fields if we have 2+ combinatorial elements
        if len(combinatorial_elements) >= 2:
            # Also include device_id/ip_address if present
            for key, value in data.items():
                if key in ['device_id', 'ip_address'] and value is not None:
                    combinatorial_elements.append(key)
            return combinatorial_elements
        else:
            return []

    def redact_pii_field(self, key: str, value: Any) -> str:
        """Redact a PII field based on its type"""
        if value is None:
            return str(value)

        value_str = self.convert_scientific_to_number(str(value))

        # Phone number: show first 2 and last 2 digits
        if key == 'phone' or (len(value_str) == 10 and value_str.isdigit()):
            return f"{value_str[:2]}XXXXXX{value_str[-2:]}"

        # Aadhar: show last 4 digits
        elif key == 'aadhar' or (len(value_str) == 12 and value_str.isdigit()):
            return f"XXXXXXXX{value_str[-4:]}"

        # Passport: show first letter
        elif key == 'passport':
            return f"{value_str[0]}XXXXXXX" if len(value_str) > 0 else "[REDACTED_PII]"

        # UPI ID: show first part before @ and domain
        elif key == 'upi_id':
            if '@' in value_str:
                parts = value_str.split('@')
                username = parts[0][:2] + 'X' * (len(parts[0]) - 2) if len(parts[0]) > 2 else 'XXX'
                return f"{username}@{parts[1]}"
            return "[REDACTED_PII]"

        # Name: show first letter of each part
        elif key == 'name':
            parts = value_str.split()
            redacted_parts = []
            for part in parts:
                if len(part) > 0:
                    redacted_parts.append(f"{part[0]}{'X' * (len(part) - 1)}")
            return " ".join(redacted_parts)

        # Email: mask username part
        elif key == 'email':
            if '@' in value_str:
                username, domain = value_str.split('@', 1)
                if len(username) > 2:
                    masked_username = f"{username[:2]}{'X' * (len(username) - 2)}"
                else:
                    masked_username = 'XXX'
                return f"{masked_username}@{domain}"
            return "[REDACTED_PII]"

        # Address: partial redaction
        elif key == 'address':
            # Replace numbers with X but keep structure
            redacted = re.sub(r'\d+', lambda m: 'X' * len(m.group()), value_str)
            return redacted

        # Device ID, IP address
        elif key in ['device_id', 'ip_address']:
            return "[REDACTED_PII]"

        return "[REDACTED_PII]"

    def process_record(self, record_data: Dict) -> Tuple[Dict, bool]:
        """Process a single record and return redacted data and PII flag"""
        standalone_pii = self.detect_standalone_pii(record_data)
        combinatorial_pii = self.detect_combinatorial_pii(record_data)

        all_pii_fields = list(set(standalone_pii + combinatorial_pii))
        has_pii = len(all_pii_fields) > 0

        redacted_data = {}
        for key, value in record_data.items():
            if key in all_pii_fields:
                redacted_data[key] = self.redact_pii_field(key, value)
            else:
                redacted_data[key] = value

        return redacted_data, has_pii

def process_csv_file(input_file: str, output_file: str):
    """Process the input CSV file and generate redacted output"""
    try:
        # Read the CSV file
        df = pd.read_csv(input_file, dtype=str)

        # Initialize the detector
        detector = PIIDetectorRedactor()

        # Process each record
        results = []
        for index, row in df.iterrows():
            try:
                # Parse the JSON data
                record_data = json.loads(row['data_json'])

                # Process the record
                redacted_data, has_pii = detector.process_record(record_data)

                # Add to results
                results.append({
                    'record_id': row['record_id'],
                    'redacted_data_json': json.dumps(redacted_data),
                    'is_pii': has_pii
                })

            except json.JSONDecodeError as e:
                print(f"Error parsing JSON in record {row['record_id']}: {e}")
                results.append({
                    'record_id': row['record_id'],
                    'redacted_data_json': row['data_json'],
                    'is_pii': False
                })

        # Create output DataFrame
        output_df = pd.DataFrame(results)

        # Save to CSV
        output_df.to_csv(output_file, index=False)

        print(f"Processing complete!")
        print(f"Total records processed: {len(results)}")
        print(f"Records with PII: {sum(1 for r in results if r['is_pii'])}")
        print(f"Records without PII: {sum(1 for r in results if not r['is_pii'])}")
        print(f"Output saved to: {output_file}")

    except Exception as e:
        print(f"Error processing file: {e}")
        sys.exit(1)

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_candidate_name.py <input_csv_file>")
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = "redacted_output_candidate_full_name.csv"

    process_csv_file(input_file, output_file)
