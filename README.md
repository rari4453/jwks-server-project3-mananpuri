# jwks server project 3 - Manan Puri

a jwks server in python. same as project 2 but the private keys are now encrypted with aes before they go in the sqlite database. it also has users, an auth log and a rate limiter.

## how to run

set NOT_MY_KEY first, it is the secret that locks the keys. it is never saved in the code.

    pip install -r requirements.txt
    $env:NOT_MY_KEY = "pick-something-long"
    python main.py

it makes totally_not_my_privateKeys.db in the folder you run it from. use the same NOT_MY_KEY every time or the old keys cant be read.

## endpoints

- POST /register takes a username and email and gives back a password (uuid). the password is saved as an argon2 hash.
- POST /auth gives back a jwt. add ?expired to sign it with an expired key. only 10 requests per second, over that gets a 429.
- GET /.well-known/jwks.json shows the keys that havent expired yet.

all the sql uses ? placeholders so theres no sql injection.

## tests

    python -m pytest --cov --cov-report=term-missing

## gradebot

    gradebot.exe project-3 --run "python main.py" --port 8080 --code-dir . --database totally_not_my_privateKeys.db

screenshots of gradebot and the test coverage are in this repo.
