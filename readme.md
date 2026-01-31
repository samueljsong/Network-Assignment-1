python3 -m venv venv
source venv/bin/activate
pip install passlib bcrypt

python3 worker.py -c <controller_ip> -p 9000


python3 controller.py -f ./shadow_copy.txt -u <username> -p 9000


MD5 ($1$):
$1$salt123$ZdVOrJ9.Q6efUuCNaGYDa/

SHA256 ($5$):
$5$rounds=535000$salt123$LOIUI9bc6cTIldinJYhMxxKTfNLpLzysOf6PFyaHMf9

SHA512 ($6$):
$6$rounds=656000$salt123$LhyCEMUBsvI/QXFBOfWCEzC46UFRWn2nDeATPgM7LlX.qt/vHCshbFu3oouAFrV6Bcddu6bewoi/s1R0y2YwD1

bcrypt ($2b$):
$2b$10$mwN0vZ0gEgwtUNcT5vEo1epoD7beMGW.WZLdWmyiUQx2P7pOlo3kW