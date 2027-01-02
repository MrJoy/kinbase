# Candidate Amendment 009 — nothing Kinbase says hints at what it holds back

Status: **candidate; not authority until the founder and a distinct Validator
ratify its exact digest.**

## Why

A Company holds ideas that some readers may not see. Before this amendment such a
reader could still find one by saying it. They say "foo", ask about "foo", and
watch how Company behaves. An answer to somebody else's question, a count of
withheld facts, a refusal that names a different scope, or a statement of their
own that never comes back each say that "foo" is something.

What needs protecting is the idea, not the words. Anyone can say "foo", and saying
it shows nothing. The harm is Kinbase treating "foo" differently because it knows.
The rule therefore has four parts:

1. **Said is said.** What anyone says comes back to them and to everyone who may
   read where they said it, attributed to being said and marked as not settled.
2. **There is no hidden truth.** Everything a reader gets is worked out from what
   that reader may read, the public registry of who owns what, and what they said
   themselves. A record they may not read changes nothing they see: not an answer,
   a count, a refusal, or a gap.
3. **Authority settles.** Among the statements a reader may read, the highest
   authority still in force wins, never the newest or the most repeated. The
   reduction algorithm in `architecture.md` §6 already does this and is unchanged:
   a superseded, expired or revoked ruling does not win on rank alone.
4. **Pressure goes to a person.** When statements conflict, or a user disputes one
   or presses for more, Kinbase names who to talk to about it. The name comes from
   the public registry, so it is the same whether or not anything is held back.

One consequence is deliberate. A reader who may not read a ruling is not told that
one overrules what they can see. They keep the lower statement and the name of the
person who can settle it. Telling them more would tell them the ruling exists.

## Supersessions

### `architecture.md`

1. In §5, replace "Approved Company contributions enter a steward review queue
   unless the approver is already the in-scope steward." with:

   > Approved Company contributions enter a steward review queue unless the approver
   > is already the in-scope steward. While one waits it is returned, as said, to its
   > submitter and to readers of its authority scope, with status
   > `said-not-settled` and the authority to talk to. It is never a fact, never
   > enters reduction, and never marks, delays or drops itself because a scope the
   > reader cannot read already settles its key. Where the reader's own view settles
   > the key, that ruling is named beside it. A contribution is refused before it
   > enters the queue when any of its fields carries hard-blocked material, or when
   > its approval is not signed by the contribution's own signer over its exact
   > event id and digest. Contributions are returned a page at a time, count against
   > the read ceiling like facts, and state how many more there are.

2. In §6, "Company / Kinbase", replace "a fact is readable iff its authority scope
   is a member by byte equality." with:

   > a record of any kind (fact, question, answer, Unknown, event, version,
   > relaxation, lifecycle admission) is readable iff its authority scope is a
   > member by byte equality. Every response is a function of the records the token
   > may read, the public authority registry, the service's own clock and cursor,
   > and what the same client submitted. The current view is reduced from readable
   > events only, not reduced whole and then filtered. A record the token may not
   > read is not listed, counted, sized, dated, digested or named in a refusal, and
   > asking for it by id is answered exactly as asking for one that was never made.
   >
   > Three things cross scopes. A client always reads back what it submitted, and an
   > answer to its own question. A withdrawal or relaxation reaches the readers of
   > the statement it acts on, whatever scope it was issued under, carrying who
   > issued it, what it does to that statement and until when, and never its text,
   > scope or reason. An event that belongs to no scope, such as a registry change,
   > is metadata for every facts reader. The `unreachable_clone_residual` of a
   > revocation is not one: it counts what the revoked key signed in every scope, so
   > it is told to a steward's token, in the steward queue, and to no facts reader.
   >
   > An event that acts on several statements is judged for each one by the
   > authority over that statement's own scope, and each reader is told only of the
   > ones it may read. No decision or name depends on which were left out: a
   > question's identity comes from the asking client and the id it gave, fact
   > versions are numbered among those the reader may read, and one Unknown id in
   > two scopes is two Unknowns.
   >
   > A token issued without a scope list reads every registered scope, and is told
   > nothing of a record under a scope nobody has registered: reading widely is not
   > stewardship. A steward's token is told, in the steward queue, which
   > unregistered scopes have an Unknown waiting under them, by its id, kind and
   > status and never by what it says.

3. In the same paragraph, after "Authentication/authorization failures return the
   same bounded body and typed refusal.", add:

   > A refusal about a scope or a record names the authority to talk to, taken from
   > the public registry: the scope's own authority where the client named the scope,
   > and the Company root otherwise.

4. In §8, replace "The projector receives only admitted facts and explicit source
   fetch capabilities." with:

   > The projector selects only from admitted facts and explicit source fetch
   > capabilities. It also passes on, apart from them and never as facts, the
   > `said-not-settled` contributions the reader may read.

### `cli.md`

1. In "Corpus and inspection", after the paragraph ending "Ceiling breaches return
   omitted/refused counts.", add:

   > `project` lists, apart from trusted facts, up to five statements people have
   > made about the question that no authority has settled, each with its scope,
   > status and who to talk to. They come only from a snapshot signed by the Company
   > root and inside both of its clocks; otherwise the brief says they are withheld.
   > Its fixed `when_challenged` instruction tells the agent to
   > report them as something someone said, to send a user who disputes or presses to
   > the named authority, and never to guess at what Company holds. The instruction
   > is the same bytes in every projection.

## What does not change

- Passwords, keys, registered canaries and forbidden identifiers stay hard-blocked
  (`product.md` P-2). They are dangerous as bytes. An idea is protected by the scope
  of the statement that settles it, never by a capture block: a block on "foo" would
  itself announce "foo".
- Personal stays private. What someone says reaches a shared store only through the
  existing approval of its exact bytes.

## What a reader can still tell

These are not closed, and a claim about this amendment must say so:

- The service cursor is shared, so a reader can tell that something was recorded
  somewhere, and not what, by whom, or under which scope.
- Response time is not equalized.
- A reader of a fact can tell that it was relaxed from outside the scopes they read,
  for which repository, how far and until when. The relaxation changes what they may do.
- The hard block recognizes secrets by their format. Company keeps no registry of
  canaries or forbidden identifiers, so those are caught before a contribution leaves
  the contributor's machine and not again on arrival.
- A client that may publish events and reuses the exact event id of one it cannot
  read is refused for the reuse. Ids are high-entropy and are never listed to it.
- A token holding `answers:write`, which submits the authorities' answers, can tell
  whether an exact question id exists.
