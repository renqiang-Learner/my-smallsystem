import connectdb_config
try:
    connection=connectdb_config.connect()
    print("数据库连接成功")
    with connection.cursor() as cursor:
        sql="select * from userpassword"
        cursor.execute(sql)
        result=cursor.fetchall()
        print(f"查询结果:{result}")
except pymysql.Error as e:
    print(f"数据库链接失败:{e}")
finally:
    connection.close()