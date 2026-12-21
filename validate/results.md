# sudo-rs-check model vs. sudo-rs visudo -c

| release | cases | ran | agree | disagree |
|---|---|---|---|---|
| 0.2.13 | 18 | 18 | 17 | c13-reserved-alias.sudoers |
| 0.2.14 | 18 | 18 | 17 | c13-reserved-alias.sudoers |
| 0.2.15 | 18 | 18 | 17 | c13-reserved-alias.sudoers |
| 0.2.16 | 18 | 18 | 17 | c13-reserved-alias.sudoers |

Grades: `{"P1_agreement": {"0.2.13": "pass", "0.2.14": "pass", "0.2.15": "pass", "0.2.16": "pass"}, "P2_0216_value_after_unknown_cuts_line": "pass", "P3_unknown_setting_drops_line_013_not_016": {"0.2.13": "pass", "0.2.16": "pass"}, "P4_bracket_argument": {"0.2.15": "pass", "0.2.16": "pass"}}`
