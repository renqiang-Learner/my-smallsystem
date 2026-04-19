from fastapi import FastAPI, Query, Depends, HTTPException, status, Response,Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from datetime import datetime, timedelta
from captcha.image import ImageCaptcha
import jwt
import hashlib
import connectdb_config
import pymysql
import random
import string
import uuid
import redis_config
import smtplib
import ssl
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


redis_client = redis_config.connect()
app = FastAPI()

# CORS 配置
app.add_middleware(
    CORSMiddleware, 
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# JWT 配置
SECRET_KEY = "your-secret-key-here-change-in-production"  # 生产环境应该使用环境变量
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 1  # token 有效期 1 分钟
REFRESH_TOKEN_EXPIRE_DAYS = 7  # refresh token 有效期 7 天



# 安全配置
security = HTTPBearer()

# 数据模型
class LoginRequest(BaseModel):
    username: str
    password: str
    phone: str = None

class Token(BaseModel):
    access_token: str
    token_type: str
    expires_in: int

class TokenData(BaseModel):
    username: str
    device_fingerprint: str

class signupData(BaseModel):
    username: str
    email: str
    password: str
    confirmPassword: str
    code: str
 
#工具函数（生成设备指纹）
def create_fingerprint(request: Request):
    #获取用户的ip
    clent_ip= request.client.host
    #获取用户的user_agent（浏览器的类型）如果没有则默认为空
    user_agent = request.headers.get("User-Agent","")
    #将IP与我们的浏览器类型拼接起来
    fingerprint_source = f"{clent_ip}:{user_agent}"
    #先使用encodejiajia
    return hashlib.md5(fingerprint_source.encode()).hexdigest()

# 工具函数
def create_access_token(data: dict, expires_delta: timedelta = None, request: Request = None, device_fingerprint: str = None):
    """创建 JWT token"""
    to_encode = data.copy()

    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    if device_fingerprint:
        to_encode.update({"device_fingerprint": device_fingerprint})
    else:
        device_fingerprint = create_fingerprint(request)
        to_encode.update({"device_fingerprint": device_fingerprint})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def verify_token(token: str):
    """验证 JWT token"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        device_fingerprint: str = payload.get("device_fingerprint")
        if username is None or device_fingerprint is None:
            return None
        return TokenData(username=username,device_fingerprint=device_fingerprint)
    except jwt.PyJWTError:   
        return None

async def get_current_user(request: Request):
    """获取当前用户（依赖注入）"""
    token = request.cookies.get("access_token")
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Cookie 中未找到访问令牌 (access_token)",
            headers={"WWW-Authenticate": "Cookie"},
        )
    # 判断是否包含 Bearer 如果包含则我们去掉
    if token.startswith("Bearer "):
        token = token[7:]

    # 验证 token
    token_data = verify_token(token)
    if token_data is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="无效的认证信息",
            headers={"WWW-Authenticate": "Cookie"},
        )
    
    # 调试信息：打印设备指纹
    current_fingerprint = create_fingerprint(request)
    print(f"Token 中的指纹：{token_data.device_fingerprint}")
    print(f"当前请求的指纹：{current_fingerprint}")
    print(f"指纹匹配：{token_data.device_fingerprint == current_fingerprint}")
    
    # 设备指纹验证
    if token_data.device_fingerprint != current_fingerprint:
        print("设备指纹不匹配！")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="设备指纹不匹配，可能存在安全风险",
            headers={"WWW-Authenticate": "Cookie"},
        )
    print("设备指纹匹配，验证通过！")
    return token_data

# API 路由
from fastapi.responses import StreamingResponse
import asyncio

@app.get("/api/hello")
async def hello(name: str = Query(default="World")):
    """Server-Sent Events 接口，逐字发送数据"""
    async def event_generator():
        full_text = f"hello {name} 欢迎来我的系统，你好，我是你的AI助手"
        for char in full_text:
            yield f"data:{char}\n\n"
            await asyncio.sleep(0.1)  # 100ms 延迟
    
    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive"
        }
    )
@app.post("/api/login")
#登录函数参数入口：data为用户输入的用户名和密码，response为了返回cookie，request为了获取用户设备指纹
def login(data: LoginRequest, response: Response,request: Request):
    """登录接口，返回 token"""
    if not data.username or not data.password:
        return {
            "code":400,
            "success":False,
            "message":"用户名或密码为空"
        }
    try:
        connection=connectdb_config.connect()
        print("数据库连接成功")
        with connection.cursor() as cursor:
            # 直接查询指定用户名的用户信息
            sql="select * from userpassword where username = %s"
            cursor.execute(sql, (data.username,))
            user = cursor.fetchone()
            print(f"查询结果: {user}")
            
            # 1. 检查用户名是否存在
            if not user:
                return {
                    "success": False,
                    "message": "用户名不存在",
                    "code": 400
                }
            
            # 2. 验证密码是否正确
            if user['password'] != data.password:
                return {
                    "success": False,
                    "message": "密码错误",
                    "code": 401
                }
            
    except pymysql.Error as e:
        print(f"数据库链接失败:{e}")
        return {
            "success": False,
            "message": f"数据库连接失败: {str(e)}",
            "code": 500
        }
    finally:
        if 'connection' in locals():
            connection.close()
    
    # 3. 生成 token
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    device_fingerprint = create_fingerprint(request)
    access_token = create_access_token(
        data={"sub": data.username},
        expires_delta=access_token_expires,
        device_fingerprint=device_fingerprint
    )
    Refresh_token_expires = timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    refresh_token = create_access_token(
        data={"sub": data.username},
        expires_delta=Refresh_token_expires,
        device_fingerprint=device_fingerprint
    )
    response.set_cookie(
        key="access_token",
        value=f"Bearer {access_token}",
        httponly=True,
        max_age=1800,
        secure=False,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key="refresh_token",
        value=f"Bearer {refresh_token}",
        httponly=True,
        max_age=604800,
        secure=False,
        samesite="lax",
        path="/",
    )
    # 4. 返回 数据（cookie自动携带）
    return {
        "success": True,
        "message": f"登录成功，欢迎 {data.username}！,已经采用双token机制",
        "code": 200,
        "data": {
            "username": data.username,
            "login_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
    }

@app.get("/api/protected")
def protected_route(current_user: TokenData = Depends(get_current_user)):
    """需要 token 认证的受保护路由"""
    return {
        "success": True,
        "message": f"欢迎访问，{current_user.username}！",
        "data": {
            "username": current_user.username,
            "access_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
    }
#用来测试依赖函数与verify_token函数
@app.get("/api/user/info")
def get_user_info(current_user: TokenData = Depends(get_current_user)):
    """获取当前用户信息"""
    return {
        "success": True,
        "code": 200,
        "data": {
            "username": current_user.username,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
    }
@app.post("/api/refresh")
def refresh_token(request: Request, response: Response,):
    """刷新 token"""
    refresh_token = request.cookies.get("refresh_token")
    if not refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Cookie 中未找到刷新令牌 (refresh_token)"
        )
    if refresh_token.startswith("Bearer "):
        refresh_token = refresh_token[7:]
    user = verify_token(refresh_token)
    if user is None:
        response.delete_cookie("access_token")
        response.delete_cookie("refresh_token")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="刷新令牌已过期，请重新登录"
        )
    device_fingerprint = create_fingerprint(request)
    if user.device_fingerprint != device_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="设备指纹不匹配，可能存在安全风险"
        )
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username, "device_fingerprint": device_fingerprint},
        expires_delta=access_token_expires
    )
    refresh_token_expires = timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS) 
    refresh_token = create_access_token(data={"sub": user.username, "device_fingerprint": device_fingerprint}, expires_delta=refresh_token_expires)
    response.set_cookie( 
        key="access_token",
        value=f"Bearer {access_token}",
        httponly=True,
        secure=False,
        samesite="lax",
        path="/"
    )    
    response.set_cookie(
        key="refresh_token",
        value=f"Bearer {refresh_token}",
        httponly=True,
        secure=False,
        samesite="lax",
        path="/"
    )
    return {
        "success": True,
        "message": "Token 刷新成功",
        "code": 200
    }     
@app.post("/api/logout")
def logout(request:Request,response:Response):
    """登出接口"""
    response.delete_cookie("access_token")
    response.delete_cookie("refresh_token")
    return {
        "success": True,
        "message": "登出成功",
        "code": 200
    }
@app.post("/api/signup")
def signup(data: signupData):
    """注册接口"""
    # 第一步：参数验证
    # 检查参数是否为空
    if not data.username or not data.email or not data.password or not data.confirmPassword or not data.code:
        return {
            "success": False,
            "message": "参数不能为空",
            "code": 400
        }
    
    # 检查 QQ 邮箱格式是否正确
    import re
    qq_email_pattern = r'^[1-9]\d{4,10}@qq\.com$'
    if not re.match(qq_email_pattern, data.email):
        return {
            "success": False,
            "message": "请输入正确的QQ邮箱格式",
            "code": 400
        }
    
    # 检查密码与确认密码是否一致
    if data.password != data.confirmPassword:
        return {
            "success": False,
            "message": "密码与确认密码不一致",
            "code": 400
        }
    
    # 第二步：验证码验证
    try:
        # 从 Redis 获取验证码
        redis_key = f"captcha:{data.email}"
        stored_code = redis_client.get(redis_key)
        
        if not stored_code:
            return {
                "success": False,
                "message": "验证码已过期或不存在",
                "code": 400
            }
        
        # 验证验证码是否正确（处理字节和字符串两种情况）
        stored_code_str = stored_code.decode() if isinstance(stored_code, bytes) else stored_code
        if data.code != stored_code_str:
            return {
                "success": False,
                "message": "验证码不正确",
                "code": 400
            }

    except Exception as e:
        print(f"获取验证码失败: {e}")
        return {
            "success": False,
            "message": "验证码验证失败",
            "code": 500
        }
    
    # 第三步：检查邮箱是否已注册
    try:
        connection = connectdb_config.connect()
        with connection.cursor() as cursor:
            # 检查邮箱是否已存在
            check_email_sql = "SELECT * FROM userpassword WHERE email = %s"
            cursor.execute(check_email_sql, (data.email,))
            existing_email = cursor.fetchone()
            
            if existing_email:
                return {
                    "success": False,
                    "message": "邮箱已注册",
                    "code": 400
                }
            
            # 检查用户名是否已存在
            check_username_sql = "SELECT * FROM userpassword WHERE username = %s"
            cursor.execute(check_username_sql, (data.username,))
            existing_user = cursor.fetchone()
            
            if existing_user:
                return {
                    "success": False,
                    "message": "用户名已存在",
                    "code": 400
                }
            
            # 获取 userpassword 表的最大 id
            cursor.execute("SELECT MAX(id) as max_id FROM userpassword")
            result = cursor.fetchone()
            max_id = result.get('max_id') if result else None
            new_id = (max_id or 0) + 1
            
            # 插入新用户（显式提供 id，包含 email 字段）
            insert_sql = "INSERT INTO userpassword (id, username, password, email,sex,status) VALUES (%s, %s, %s, %s,'男','1')"
            cursor.execute(insert_sql, (new_id, data.username, data.password, data.email))
            connection.commit()

            print(f"用户 {data.username} 注册成功")
            
            return {
                "success": True,
                "message": "注册成功",
                "code": 200
            }
    except pymysql.Error as e:
        print(f"注册失败: {e}")
        return {
            "success": False,
            "message": f"注册失败: {str(e)}",
            "code": 500
        }
    finally:
        if 'connection' in locals():
            connection.close()
@app.get("/api/phone")
def captcha():
    """生成验证码接口"""
    code_text = ''.join(random.choices(string.digits+string.ascii_uppercase,k=4))
    captcha_key = str(uuid.uuid4())
    
    image = ImageCaptcha(width=120,height=50)
    data = image.generate(code_text)

    # 尝试将验证码存储到 Redis
    try:
        redis_key=f"captcha:{captcha_key}"    
        redis_client.set(redis_key, code_text.lower(), ex=300)
        print(f"验证码 {code_text} 已存储到 Redis，key: {redis_key}")
    except Exception as e:
        print(f"Redis 连接失败，验证码将不会被存储: {e}")
    
    data.seek(0)
    
    response = StreamingResponse(data,media_type="image/png")
    response.headers["X-Captcha-Key"] = captcha_key 
    return response

@app.get("/api/captcha")
def send_email_captcha(email: str = Query(..., description="QQ邮箱")):
    """发送邮箱验证码接口"""
    if not email:
        raise HTTPException(status_code=100,detail="QQ邮箱为空,请输入QQ邮箱")
    # 验证邮箱格式
    import re
    qq_email_pattern = r'^[1-9]\d{4,10}@qq\.com$'
    if not re.match(qq_email_pattern, email):
        raise HTTPException(status_code=400, detail="请输入正确的QQ邮箱格式")
    
    # 生成验证码
    code_text = ''.join(random.choices(string.digits, k=6))
    print(f"生成的验证码: {code_text}")
    # 尝试将验证码存储到 Redis
    try:
        redis_key = f"captcha:{email}"
        # 无论是否存在，都设置新的验证码和过期时间
        if(redis_client.get(redis_key)):
            print(f"验证码 {redis_key} 已存在，将被覆盖")
        redis_client.set(redis_key, code_text, ex=600)  # 10分钟有效期
        print(f"验证码 {code_text} 已存储到 Redis，key: {redis_key}")
    except Exception as e:
        print(f"Redis 连接失败，验证码将不会被存储: {e}")
        raise HTTPException(status_code=500, detail="验证码存储失败")
    
    # 从数据库中获取邮箱账号和密码
    try:
        conn = connectdb_config.connect()
        cursor = conn.cursor()
        # 假设数据库中有一个 email_config 表，存储了发件人的邮箱和密码
        cursor.execute("SELECT email, password FROM sender_email")
        result = cursor.fetchone()
        if not result:
            raise HTTPException(status_code=500, detail="发件人邮箱配置不存在")
        print(f"从数据库中获取到的邮箱配置: {result}")
        # result is a dict, extract values by key
        sender_email = result['email']
        sender_password = result['password']
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"获取邮箱配置失败: {e}")
        raise HTTPException(status_code=500, detail="获取邮箱配置失败")
    
    # 发送邮件
    try:
        # 邮件内容
        subject = "验证码"
        body = f"您的验证码是：{code_text}，有效期为10分钟，请尽快使用。"
        
        # 创建邮件
        msg = MIMEMultipart()
        msg['From'] = sender_email
        msg['To'] = email
        msg['Subject'] = subject
        msg.attach(MIMEText(body, 'plain', 'utf-8'))
        
        # 连接SMTP服务器
        # 使用QQ邮箱的SMTP服务器，端口为587，STARTTLS方式
        server = smtplib.SMTP("smtp.qq.com", 587)
        server.starttls()
        server.login(sender_email, sender_password)
        server.send_message(msg)
        server.quit()
        
        print(f"验证码 {code_text} 已发送到邮箱 {email}")
    except Exception as e:
        print(f"发送邮件失败: {e}")
        raise HTTPException(status_code=500, detail="发送邮件失败")
    
    return {"code": 200, "message": "验证码已发送到您的邮箱"}
  

   
                        
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)