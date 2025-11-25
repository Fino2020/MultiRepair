from openai import OpenAI
import openai
from pydantic import BaseModel


# def CloseAI():
#     client = OpenAI(
#         # openai系列的sdk，包括langchain，都需要这个/v1的后缀
#         base_url='https://api.openai-proxy.org/v1',
#         api_key='sk-Bk5q9w6QIIVLvjOoFT2nWfR3VkZYvSn1pRUov90m5CCH7vYH',
#     )
#
#     chat_completion = client.chat.completions.create(
#         messages=[
#             {
#                 "role": "user",
#                 "content": "please repair this vulnerable function: void\npdf_dict_put_drop(fz_context *ctx, pdf_obj *obj, pdf_obj *key, pdf_obj *val)\n{\n\tfz_try(ctx)\n\t\tpdf_dict_put(ctx, obj, key, val);\n\tfz_always(ctx)\n\t\tpdf_drop_obj(ctx, val);\n\tfz_catch(ctx)\n\t\tfz_rethrow(ctx);\n}",
#             }
#         ],
#         model="deepseek-reasoner",
#     )
#     text = chat_completion.choices[0].message.content
#
#     print(text)
class PatchFunction(BaseModel):
	function: str


def OneChat(question):
	openai.api_key = "sk-xSlmMir552iW2ARh8XfjLiPAGcQHk2v0RKjCmjbyI2rh8o7l"
	openai.base_url = 'https://chatapi.onechats.top/v1/'
	client = OpenAI(api_key=openai.api_key, base_url=openai.base_url)

	def get_response(question):
		response = client.chat.completions.create(
			# model="gpt-4o-2024-05-13",
			# model="gemini-1.5-flash-002",
			model="gemini-2.0-flash",
			messages=[
				{ "role": "system", "content": "You are now playing the role of a vulnerability repair expert." },
				{ "role": "user", "content": question },
			],
		)
		text = response.choices[0].message.content
		return text

	print('normal', get_response(question))


# def struct_output(question):
# 	response = client.beta.chat.completions.parse(
# 		model="gpt-4o-mini",
# 		messages=[
# 			{ "role": "system", "content": "You are now playing the role of a vulnerability repair expert." },
# 			{ "role": "user", "content": question },
# 		],
# 		response_format=PatchFunction
# 	)
# 	text = response.choices[0].message.parsed
# 	return text.function
#
# print('structed', struct_output(question))


if __name__ == '__main__':
	text = '''// Provide a fix for the vulnerable function

// Vulnerable Function
  void AccountSettings::slotOpenOC()
  {
     if (_OCUrl.isValid())

         QDesktopServices::openUrl(_OCUrl);
  }

Let's think step by step. The vulnerable location is in the call of the "QDesktopServices::openUrl". The line is currently: QDesktopServices::openUrl(_OCUrl);.

// Fixed Function
  void AccountSettings::slotOpenOC()
  {
     if (_OCUrl.isValid()) {

         Utility::openBrowser(_OCUrl);
     }
  }

// Provide a fix for the vulnerable function

// Vulnerable Function
  static js_Ast *bitor(js_State *J, int notin)
  {
        js_Ast *a = bitxor(J, notin);
        while (jsP_accept(J, '|'))
                a = EXP2(BITOR, a, bitxor(J, notin));
        return a;
  }

Let's think step by step. The vulnerable location is inside the "while-loop". The line is currently: a = EXP2(BITOR, a, bitxor(J, notin));. The stack overflow occurs because the depth of the AST is not being maintained correctly within the while loop. Specifically, when the parser encounters multiple consecutive | operators, it results in excessive recursive calls, ultimately leading to a stack overflow.

// Fixed Function
  static js_Ast *bitor(js_State *J, int notin)
  {
        js_Ast *a = bitxor(J, notin);
        SAVEREC();
        while (jsP_accept(J, '|')) {

                INCREC();
                a = EXP2(BITOR, a, bitxor(J, notin));
        }
        POPREC();
        return a;
  }

// Provide a fix for the vulnerable function

// Vulnerable Function
static char *
getName(struct SWF_ACTIONPUSHPARAM *act)
{
        char *t;

        switch( act->Type )
        {
        case PUSH_STRING: /* STRING */
                t=malloc(strlen(act->p.String)+3);
                /*
                strcpy(t,"\");
                strcat(t,act->p.String);
                strcat(t,"\"");
                */
                strcpy(t,act->p.String);
                if(strlen(t)) /* Not a zero length string */
                        return t;
                else
                        return "this";
        #if 0
          case 4: /* REGISTER */
                        t=malloc(4); /* Rdd */
                        printf(t,"R%d", act->p.RegisterNumber );
                        return t;
        #endif
        case PUSH_CONSTANT: /* CONSTANT8 */
                if (pool[act->p.Constant8] != NULL) {
                        t=malloc(strlenext(pool[act->p.Constant8])+1);
                        strcpyext(t,pool[act->p.Constant8]);
                        if(strlen(t)) /* Not a zero length string */
                                return t;
                        else
                        {
                                t=realloc(t,6);
                                return strcpy(t,"this");
                        }
                } else {
                        return "this";
                }
        case PUSH_CONSTANT16: /* CONSTANT16 */
                if (pool[act->p.Constant16] != NULL) {
                        t=malloc(strlenext(pool[act->p.Constant16])+1);
                        strcpyext(t,pool[act->p.Constant16]);
                        if(strlen(t)) /* Not a zero length string */
                                return t;
                        else
                        {
                                t=realloc(t,6);
                                return strcpy(t,"this");
                        }
                } else {
                        return "this";
                }
        default:
                return getString(act);
        }
}

Let's think step by step. The vulnerable line that triggerred the vulnerability is              if (pool[act->p.Constant8] != NULL) { in line 28. Note: The root cause of the vulnerability is due to , and the crash-free-constraint is ((8 * @var(integer, act->p.Constant8)) < @var(integer, crepair_size(pool))).
Please generate the patch function of the provided vulnerable function according to the vulnerable function and the information provided. Do not omit any unchanged statements in the output patch and provide the total patch function with any omit; it is essential to maintain the integrity of functions. Please use formatted output and make sure the function you provide is compilable, without the need for header files or other functions and any textual explanations.
'''
	OneChat(text)
