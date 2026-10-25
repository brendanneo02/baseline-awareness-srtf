The purpose of this repository is to  have a Security Regression Testing Framework (SRTF) that is being made into practical based on the report planning from Capstone Project 1

Below are the steps required for this framework to function. 

To ensure that python scripts are working
1. cd /Users/brendangoh/VSCode_Projects/CapstoneProject/baseline-awareness-srtf
2. type "source .venv/bin/activate"

To exit .venv
1. type "deactivate" in terminal

To initialize docker components
1. cd /Users/brendangoh/VSCode_Projects/CapstoneProject/baseline-awareness-srtf/testbeds
2. docker compose start (This will start up 4 containers dvwa, juiceshop, webgoat, and dvwa-db)
3. docker start jenkins (This will start up jenkins only)

To stop docker components
1. cd /Users/brendangoh/VSCode_Projects/CapstoneProject/baseline-awareness-srtf/testbeds
2. docker compose stop
3. docker stop jenkins