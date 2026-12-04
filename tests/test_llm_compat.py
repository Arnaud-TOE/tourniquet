from tourniquet.llm import OpenAICompat, function_call, json_schema, make_client, usage


def test_gemini_schema_becomes_json_schema():
    s = {"type": "OBJECT", "properties": {"a": {"type": "STRING", "enum": ["x"]},
                                          "b": {"type": "ARRAY", "items": {"type": "INTEGER"}}}, "required": ["a"]}
    assert json_schema(s) == {"type": "object", "properties": {"a": {"type": "string", "enum": ["x"]},
                                                               "b": {"type": "array", "items": {"type": "integer"}}},
                              "required": ["a"]}


def test_conversation_round_trip_keeps_tool_call_ids():
    c = OpenAICompat("vendor/model")
    resp = c._gemini_shape({"model": "vendor/model", "usage": {"prompt_tokens": 7, "completion_tokens": 3},
                            "choices": [{"message": {"content": "thinking aloud", "tool_calls": [
                                {"id": "call_9", "function": {"name": "test_patch", "arguments": '{"rules": []}'}},
                                {"id": "call_10", "function": {"name": "abstain", "arguments": "{}"}}]}}]})
    content, call = function_call(resp)
    assert call == {"name": "test_patch", "args": {"rules": []}, "id": "call_9"}
    assert usage(resp)["prompt_tokens"] == 7 and usage(resp)["served_model"] == "vendor/model"
    contents = [{"role": "user", "parts": [{"text": "context"}]}, content,
                {"role": "user", "parts": [{"functionResponse": {"name": "test_patch", "response": {"ok": 1},
                                                                 "id": "call_9"}}]}]
    msgs = c.messages("sys", contents)
    assert [m["role"] for m in msgs] == ["system", "user", "assistant", "tool"]
    assert len(msgs[2]["tool_calls"]) == 1 and msgs[2]["tool_calls"][0]["id"] == "call_9"  # only the answered call
    assert msgs[3]["tool_call_id"] == "call_9"


def test_arguments_wrapped_in_prose_are_recovered_and_gemini_ids_route_to_google():
    c = OpenAICompat("vendor/model")
    r = c._gemini_shape({"choices": [{"message": {"tool_calls": [
        {"id": "a", "function": {"name": "abstain", "arguments": 'Sure: ```{"reason": "NOT_WAF_PATCHABLE"}```'}}]}}]})
    assert function_call(r)[1]["args"] == {"reason": "NOT_WAF_PATCHABLE"}
    assert type(make_client("gemini-3.5-flash-lite")).__name__ == "Gemini"
    assert type(make_client("deepseek-ai/deepseek-v4.1-flash")).__name__ == "OpenAICompat"
