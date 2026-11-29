#!/usr/bin/env python3
"""
Integration Test Script for USB Malware Scanner Frontend

This script:
1. Tests connectivity to the backend API
2. Creates a test file with EICAR test signature
3. Attempts to upload and scan the test file
4. Verifies the scan results
"""

import os
import time
import requests
import argparse
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

def create_eicar_file(path):
    """Create a file with the EICAR test signature"""
    eicar_string = r'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    
    with open(path, 'w') as f:
        f.write(eicar_string)
    
    print(f"Created EICAR test file at {path}")
    return path

def test_backend_connection(api_url, api_key):
    """Test connectivity to the backend API"""
    try:
        response = requests.get(
            f"{api_url}/health", 
            headers={"X-API-Key": api_key},
            timeout=5
        )
        response.raise_for_status()
        print("✅ Backend API connection successful")
        return True
    except requests.exceptions.RequestException as e:
        print(f"❌ Error connecting to backend API: {e}")
        return False

def scan_test_file(api_url, api_key, file_path):
    """Upload and scan a test file"""
    try:
        with open(file_path, 'rb') as f:
            files = {'file': (os.path.basename(file_path), f)}
            response = requests.post(
                f"{api_url}/scan/test", 
                headers={"X-API-Key": api_key},
                files=files,
                timeout=10
            )
        
        if response.status_code == 200:
            result = response.json()
            print(f"✅ File scan successful. Result: {result}")
            
            # Verify the scan detected EICAR
            if result.get('infected_files', 0) > 0:
                print("✅ EICAR test file correctly identified as malicious")
            else:
                print("❌ EICAR test file not detected as malicious")
                
            return result
        else:
            print(f"❌ Error scanning file: {response.status_code} {response.text}")
            return None
    except Exception as e:
        print(f"❌ Error during scan: {e}")
        return None

def main():
    parser = argparse.ArgumentParser(description='Test the USB Malware Scanner Frontend integration with backend')
    parser.add_argument('--api-url', default=os.getenv('API_URL', 'http://localhost:8000'),
                        help='Backend API URL (default: from .env or http://localhost:8000)')
    parser.add_argument('--api-key', default=os.getenv('API_KEY'),
                        help='API Key for authentication (default: from .env)')
    
    args = parser.parse_args()
    
    if not args.api_key:
        print("❌ API Key not provided. Set it with --api-key or in the .env file.")
        return 1
    
    print(f"Testing backend connection to {args.api_url}...")
    if not test_backend_connection(args.api_url, args.api_key):
        return 1
    
    # Create temporary EICAR test file
    eicar_path = "/tmp/eicar_test.txt"
    create_eicar_file(eicar_path)
    
    try:
        print("\nScanning EICAR test file...")
        scan_result = scan_test_file(args.api_url, args.api_key, eicar_path)
        
        if scan_result:
            print("\n✅ Integration test passed!")
            return 0
        else:
            print("\n❌ Integration test failed.")
            return 1
    finally:
        # Clean up
        if os.path.exists(eicar_path):
            os.remove(eicar_path)
            print(f"Removed test file: {eicar_path}")

if __name__ == "__main__":
    exit(main())
