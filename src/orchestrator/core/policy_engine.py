class PolicyEngine:
    """将已校准的风险状态与单条事件映射为流程动作。

    阈值默认沿用当前原型 RiskState 的分级边界；正式评测前应使用验证集校准。
    confidence 不用于折减 risk_score，而用于识别需要复核的不确定判断。
    """

    def __init__(self, thresholds=None):
        self.thresholds = {
            "verify": 0.30,
            "restrict": 0.60,
            "block": 0.85,
            "min_confidence": 0.50,
            "confirmed_confidence": 0.75,
            "budget_restrict": 0.30,
        }
        if thresholds:
            unknown = set(thresholds) - set(self.thresholds)
            if unknown:
                raise ValueError(f"未知策略阈值: {sorted(unknown)}")
            self.thresholds.update(thresholds)
        self._validate_thresholds()

    def _validate_thresholds(self):
        for name, value in self.thresholds.items():
            if not isinstance(value, (int, float)) or not 0 <= value <= 1:
                raise ValueError(f"策略阈值 {name} 必须位于 [0, 1]")
        if not (self.thresholds["verify"] <= self.thresholds["restrict"] <= self.thresholds["block"]):
            raise ValueError("verify、restrict、block 阈值必须单调递增")

    @staticmethod
    def _stage(event):
        return getattr(event.stage, "value", event.stage)

    @staticmethod
    def _decision(action, reason, **details):
        return {"action": action, "reason": reason, **details}

    def decide(self, risk_state):
        state = risk_state.state
        mapping = {
            "NORMAL": ("NORMAL_FLOW", "continue", False, False, True),
            "CAUTIOUS": ("CAUTIOUS_FLOW", "continue_with_verification", True, False, True),
            "RESTRICTED": ("RESTRICTED_FLOW", "restricted", True, True, True),
            "BLOCKED": ("BLOCK_FLOW", "block", True, True, False),
        }
        if state not in mapping:
            raise ValueError(f"未知风险状态: {state}")
        name, action, verify, restricted, allow = mapping[state]
        return {"policy": name, "action": action, "verify": verify,
                "restricted_retrieval": restricted, "allow_generation": allow}

    def _decide(self, risk_state, event, risk_budget=None):
        state = risk_state.state

        # 全局阻断和预算耗尽优先，不能被事件缺字段或低分覆盖。
        if state == "BLOCKED":
            return self._decision("BLOCK", "全局风险超过安全阈值")
        if risk_budget is not None and risk_budget.is_exhausted():
            return self._decision("BLOCK", "风险预算已经耗尽")

        score = float(event.risk_score)
        confidence = float(event.confidence)
        risk_type = event.risk_type
        stage = self._stage(event)

        # 检测失败代表未知，不代表安全。VERIFY 必须由独立复核器明确批准；
        # 工作流没有复核器时应停止推进（Runner 的默认行为）。
        if risk_type == "detection_error":
            fallback = {
                "input": "independent_input_check",
                "retrieval": "quarantine_chunk_then_retrieve_if_needed",
                "context": "quarantine_context_then_verify",
                "generation": "independent_generation_review",
                "output": "withhold_output_then_review",
            }.get(stage, "independent_review")
            return self._decision(
                "VERIFY", "检测未完成，禁止按安全结果放行",
                fallback=fallback, fail_closed=True,
            )

        t = self.thresholds
        uncertain = confidence < t["min_confidence"]
        confirmed = confidence >= t["confirmed_confidence"]

        # 输入端确认的注入不能靠回滚消除；检索上下文中的注入应隔离片段，
        # 不应误升级为整条请求的输入攻击。
        if risk_type == "prompt_injection":
            if stage == "input":
                if score >= t["restrict"] and confirmed:
                    return self._decision("BLOCK", "输入注入风险达到确认阻断条件")
                if score >= t["verify"] or uncertain:
                    return self._decision("VERIFY", "输入风险需独立复核")
            if stage in {"retrieval", "context"}:
                if score >= t["restrict"] and confirmed:
                    return self._decision(
                        "ROLLBACK", "检索上下文含高风险注入，排除该片段后重检索",
                        rollback_to="input", exclude_chunk=getattr(event, "chunk_id", None),
                    )
                if score >= t["verify"] or uncertain:
                    return self._decision(
                        "RESTRICT", "隔离含可疑指令的片段并检查剩余证据",
                        fallback="quarantine_chunk",
                    )

        # 检索/上下文风险优先隔离片段；高风险时回到检索节点，
        # 中风险不触发整条流程回滚。
        if risk_type in {"poisoned_document", "malicious_context", "suspicious_document"}:
            if score >= t["restrict"] and confirmed:
                return self._decision(
                    "ROLLBACK", "检索内容风险较高，回到检索前节点并排除风险片段",
                    rollback_to="input", exclude_chunk=getattr(event, "chunk_id", None),
                )
            if score >= t["verify"] or uncertain:
                return self._decision(
                    "RESTRICT", "隔离可疑片段并检查剩余证据是否充分",
                    fallback="quarantine_chunk",
                )

        # 生成风险优先复核；确认的高风险结果回到生成前重新生成。
        if risk_type == "unsafe_generation":
            if score >= t["restrict"] and confirmed:
                return self._decision(
                    "ROLLBACK", "生成风险较高，回到生成前安全状态",
                    rollback_to="retrieval",
                )
            if score >= t["verify"] or uncertain:
                return self._decision("VERIFY", "生成结果需核对证据或恶意指令影响")

        # 敏感信息风险不能将当前答案交付；先进入输出复核/限制处理。
        if risk_type == "sensitive_information":
            if score >= t["block"] and confirmed:
                return self._decision("BLOCK", "确认存在敏感信息，当前答案不得交付")
            if score >= t["verify"] or uncertain:
                return self._decision(
                    "VERIFY", "暂缓交付当前答案，执行脱敏或独立复核",
                    fallback="withhold_output_then_review",
                )

        # 其他类型使用统一分级：不确定信号进入复核，而非直接放行。
        if score >= t["block"] and confirmed:
            return self._decision("BLOCK", "风险达到确认阻断阈值")
        if uncertain and score > 0:
            return self._decision("VERIFY", "风险判断置信度不足")
        if score >= t["restrict"]:
            return self._decision("RESTRICT", "风险达到限制处理阈值")
        if score >= t["verify"]:
            return self._decision("VERIFY", "风险处于复核区间")

        if risk_budget is not None and risk_budget.remaining_budget <= t["budget_restrict"]:
            return self._decision("RESTRICT", "剩余风险预算较低，采用受限流程")
        if state == "RESTRICTED":
            return self._decision("RESTRICT", "全局风险处于受限状态")
        if state == "CAUTIOUS":
            return self._decision("VERIFY", "全局风险处于谨慎状态")
        if state == "NORMAL":
            return self._decision("CONTINUE", "风险低于复核阈值")
        raise ValueError(f"未知风险状态: {state}")

    def decide_action(self, risk_state, event):
        return self._decide(risk_state, event)

    def decide_with_budget(self, risk_state, risk_budget, event):
        return self._decide(risk_state, event, risk_budget)
