// axios-config.js - 全局 Axios 配置文件
// 在所有 HTML 页面中引入：<script src="axios-config.js"></script>

// API 基础地址
const API_BASE = 'http://127.0.0.1:8000';

// Token 刷新相关变量
let isRefreshing = false;
let requestsQueue = [];

// 创建 axios 实例
const service = axios.create({
    baseURL: API_BASE,
    timeout: 5000,
    withCredentials: true  // 允许携带 Cookie
});

// 请求拦截器
service.interceptors.request.use(
    (config) => {
        return config;
    },
    (error) => {
        return Promise.reject(error);
    }
);

// 响应拦截器（处理 401 错误，实现无感刷新）
service.interceptors.response.use(
    (response) => response,
    async (error) => {
        const { response, config } = error;
        
        if (response && response.status === 401) {
            // 情况 1：正在刷新，加入队列等待
            if (isRefreshing) {
                return new Promise((resolve) => {
                    requestsQueue.push(() => {
                        resolve(service(config));
                    });
                });
            }
            
            // 情况 2：首次 401，执行刷新
            if (!config._retry) {
                config._retry = true;
                isRefreshing = true;
                
                try {
                    const refreshRes = await axios.post(`${API_BASE}/api/refresh`, {}, { 
                        withCredentials: true 
                    });
                    
                    console.log('Token 刷新成功', refreshRes.data);
                    
                    // 执行队列中的所有等待请求
                    requestsQueue.forEach((cb) => cb());
                    requestsQueue = [];
                    
                    // 重试原请求（新的 token 已经在 Cookie 中）
                    return service(config);
                } catch (refreshError) {
                    console.error('Token 刷新失败，请重新登录');
                    // 刷新失败，跳转到登录页
                    window.location.href = '/test.html';
                    return Promise.reject(refreshError);
                } finally {
                    isRefreshing = false;
                }
            }
        }
        
        return Promise.reject(error);
    }
);

// 导出 service 对象（全局可用）
// 在其他页面可以直接使用 service.get()、service.post() 等
