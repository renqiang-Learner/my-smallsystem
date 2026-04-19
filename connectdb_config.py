import pymysql
def connect():
  return  pymysql.connect(
        host="127.0.0.1",
        port=3306,
        user="root",
        password="123456",
        database="myself_mysql",
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor
                        )