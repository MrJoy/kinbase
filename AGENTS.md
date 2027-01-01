# Kinbase: rules for agents

Read `REVIEW.md` for the review checklist and `spec/` for the authority on behaviour.

## Law: any company can use this

This repository is part of the Centaur stack, which is designed to be used by any company. Nothing specific to one person, one company (including the project sponsor), or one team's projects, workflow or setup may be hard-coded. Names, accounts, organizations, hosts, URLs, paths, repositories, agents, models, schedules and defaults that fit only one deployment belong in configuration, with neutral defaults.

- **Workers** write code this way, and put any deployment-specific value behind a config setting.
- **Reviewers** block a change that hard-codes such a value and ask for a config setting instead.
- **Pholus** looks for these across merged work.
- A specific that is already hard-coded is a bug: report it and fix it in its own change.
