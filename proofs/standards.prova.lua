-- The org's project standards, enforced here rather than remembered. See `prova-project-standards`.
--
-- Profiles are detected from what is on disk. A deliberate exception is a waiver with a reason, an
-- owner and an end, reported as a skip rather than vanishing; past its end it is red.

local standards = require("project-standards")

standards.check {
	except = {
		-- anemnez-secret is public by design (CLAUDE.md: MIT OR Apache-2.0, a public repo): products
		-- outside the Anemnez stack hold their key material with it, so it never takes the private
		-- licence. Waived, never fixed, as anemnez-extension is (E m/7103).
		["repo/license-file"] = {
			why = "public by design: MIT OR Apache-2.0 (LICENSE-MIT, LICENSE-APACHE), never the Anemnez licence",
			owner = "G",
			ends = "2027-11-10",
		},
		["cargo/license"] = {
			why = "public by design: the workspace licence is MIT OR Apache-2.0, never LicenseRef-Anemnez-Proprietary",
			owner = "G",
			ends = "2027-11-10",
		},
	},
}
