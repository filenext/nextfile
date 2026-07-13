package response

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

type Envelope struct {
	Success int         `json:"success"`
	Msg     string      `json:"msg"`
	Code    int         `json:"code,omitempty"`
	Data    interface{} `json:"data"`
}

func OK(c *gin.Context, data interface{}, msg string) {
	if msg == "" {
		msg = "ok"
	}
	c.JSON(http.StatusOK, Envelope{Success: 1, Msg: msg, Data: data})
}

func Fail(c *gin.Context, httpStatus int, msg string, code int) {
	if code == 0 {
		code = httpStatus
	}
	c.JSON(httpStatus, Envelope{Success: 0, Msg: msg, Code: code, Data: nil})
}

func BizFail(c *gin.Context, msg string, code int) {
	if code == 0 {
		code = 400
	}
	c.JSON(http.StatusOK, Envelope{Success: 0, Msg: msg, Code: code, Data: nil})
}
