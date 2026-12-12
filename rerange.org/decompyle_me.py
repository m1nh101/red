# Decompiled with PyLingual (https://pylingual.io)
# Internal filename: secure.py
# Bytecode version: 3.11a7e (3495)
# Source timestamp: 1970-01-01 00:00:00 UTC (0)

# def main():
#     password = '526552616E67657B6433636F6D70693165645F70793768306E5F61346661647D'
#     user_input = input('Enter the user_input: ')

#     if len(user_input) != 32:
#         print('Denied.')
#         return 1
    
#     index = 0
#     for c in bytes.fromhex(password).decode('utf-8'):
#         if c != user_input[index]:
#             print('Denied.')
#             return 1
#         index = index + 1
#     else:
#         print('Welcome.')
# main()

#!/usr/bin/env python3

PASSWORD = '526552616E67657B6433636F6D70693165645F70793768306E5F61346661647D'

if __name__ == '__main__':
    print(bytes.fromhex(PASSWORD).decode(errors='replace'))