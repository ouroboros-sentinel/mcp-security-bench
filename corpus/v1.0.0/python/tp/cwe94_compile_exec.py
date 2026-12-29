def eval_template(code_text: str) -> str:
    compiled = compile(code_text, "<mcp>", "eval")
    return str(eval(compiled))
