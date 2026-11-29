#!/bin/bash

# Check if Python and pip are installed
if ! command -v python3 &> /dev/null; then
    echo "Python 3 is not installed. Please install Python 3 to continue."
    exit 1
fi

if ! command -v pip3 &> /dev/null; then
    echo "pip is not installed. Please install pip to continue."
    exit 1
fi

# Create and activate virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
echo "Activating virtual environment..."
source venv/bin/activate

# Install dependencies
echo "Installing dependencies..."
pip install -r requirements.txt

# Create uploads directory if it doesn't exist
if [ ! -d "/tmp/uploads" ]; then
    echo "Creating uploads directory..."
    mkdir -p /tmp/uploads
fi

# Run the application
echo "Starting the USB Malware Scanner Frontend..."
python app.py
