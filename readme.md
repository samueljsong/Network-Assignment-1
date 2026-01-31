python3 -m venv venv
source venv/bin/activate
pip install passlib bcrypt

python3 worker.py -c <controller_ip> -p 9000


python3 controller.py -f ./shadow_copy.txt -u <username> -p 9000
