import json

from openai import OpenAI
import openai
from json_repair import repair_json

# 定义常量
API_KEY = "sk-0xnTleuV7z3AmJzYY6l7vE3SmIthQdee831XgjshpvtCCek3"
BASE_URL = 'https://chatapi.onechats.ai/v1/'
MODEL_NAME = "gpt-4o-mini"
SYSTEM_ROLE = "You are now playing the role of a vulnerability repair expert."

openai.api_key = API_KEY
openai.base_url = BASE_URL
client = OpenAI(api_key=openai.api_key, base_url=openai.base_url)


def Structured_Result_API(question):
	"""
	调用大语言模型API获取结构化结果，返回包含修复函数和解释的JSON格式数据
	
	Args:
		question (str): 用户提出的问题
		
	Returns:
		str: 模型返回的JSON格式文本内容，包含function和explanation两个字段
	"""
	# 输入验证
	if not isinstance(question, str):
		raise TypeError("question must be a string")
	
	if not question.strip():
		raise ValueError("question cannot be empty")
	
	try:
		response = client.chat.completions.create(
			model=MODEL_NAME,
			messages=[
				{ "role": "system", "content": SYSTEM_ROLE },
				{ "role": "user", "content": question },
			],
			# response_format={
			# 	"type": "json_object",
			# }
			# 定义返回结果的JSON Schema格式，要求包含function和explanation字段
			
			response_format={
				"type":        "json_schema",
				"json_schema": {
					"name":   "patch_function_generation",
					"schema": {
						"type":                 "object",
						"properties":           {
							"function":    { "type": "string" },
							"explanation": { "type": "string" }
						},
						"required":             ["function", "explanation"],
						"additionalProperties": False
					},
					"strict": True
				}
			}
		)
		# 提取模型返回的文本内容
		text = response.choices[0].message.content
		return text
	except Exception as e:
		raise


def Normal_API(question):
	"""
	调用大语言模型API获取漏洞修复相关的回答
	
	Args:
		question (str): 用户提出的问题
		
	Returns:
		str: 模型返回的文本内容
	"""
	# 输入验证
	if not isinstance(question, str):
		raise TypeError("question must be a string")
	
	if not question.strip():
		raise ValueError("question cannot be empty")
	
	try:
		response = client.chat.completions.create(
			model=MODEL_NAME,
			messages=[
				{ "role": "system", "content": SYSTEM_ROLE },
				{ "role": "user", "content": question },
			],
		)
		# 提取模型返回的文本内容
		print("response:{}".format(response))
		text = response.choices[0].message.content
		return text
	except Exception as e:
		raise


if __name__ == '__main__':
	prompt = '''// Provide the complete fixing function for the vulnerable function

	// Vulnerable Function
	{function}
	
	Please output the patch function in JSON format.
	EXAMPLE JSON OUTPUT:
	{{
	    "function": "XXXXXXXXXXXX",
	    "explanation": "XXXXXXXXXXXX",
	}}
	
	// Patch Function'''
	text = '''void bubbleSort(int arr[], int n) {
	    int i, j, temp;
	    for (i = 0; i < n - 1; i++) {
	        for (j = 0; j < n - i - 1 - 1; j++) {
	            if (arr[j] > arr[j + 1]) {
	                temp = arr[j];
	                arr[j] = arr[j + 1];
	                arr[j + 1] = temp;
	            }
	        }
	    }
	}
	'''
	prompt = prompt.format(function=text)
	result = Structured_Result_API(prompt)
	# 输出结果转成dict
	json_result = json.loads(repair_json(result))
	print(type(json_result), json_result)
	
	text = Normal_API(prompt)
	print(type(text), text)
